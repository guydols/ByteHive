//! Tripwire thresholds, deterministic hold ids and the in-memory hold registry.
//!
//! Origins:
//! * `server-rescan` — server full rescan: `max(20, 10% pre-scan manifest)`
//! * `client-rescan` — client local rescan: `max(20, 10% pre-scan local manifest)`
//! * `inbound-ledger` — per-connection LedgerExchange:
//!   `max(100, 20% server manifest at exchange start)`
//!
//! Only deletes count (`Delete{paths}` + tombstones with `alive=false`);
//! live action records (`alive=true`) and `Rename` are excluded. Deletes
//! already tagged as live-watcher at record time are excluded by the caller.
//! Holds are in-memory and deterministic (`hold_id` hashes share id, origin
//! and the sorted paths), so an unresolved hold is re-detected after restart
//! or reconnect with the same id.

use crate::protocol::TombstoneDto;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

pub const SERVER_RESCAN_FLOOR: u64 = 20;
pub const CLIENT_RESCAN_FLOOR: u64 = 20;
pub const INBOUND_LEDGER_FLOOR: u64 = 100;
pub const SAMPLE_MAX: usize = 20;
pub const RESOLVED_CHUNK: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HoldOrigin {
    ServerRescan,
    ClientRescan,
    InboundLedger,
}

impl HoldOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            HoldOrigin::ServerRescan => "server-rescan",
            HoldOrigin::ClientRescan => "client-rescan",
            HoldOrigin::InboundLedger => "inbound-ledger",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server-rescan" => Some(HoldOrigin::ServerRescan),
            "client-rescan" => Some(HoldOrigin::ClientRescan),
            "inbound-ledger" => Some(HoldOrigin::InboundLedger),
            _ => None,
        }
    }
}

impl std::fmt::Display for HoldOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoldDecision {
    Confirm,
    Discard,
}

impl HoldDecision {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "confirm" => Some(HoldDecision::Confirm),
            "discard" => Some(HoldDecision::Discard),
            _ => None,
        }
    }
}

/// Threshold for `origin` given the pre-event manifest entry count.
pub fn threshold(origin: HoldOrigin, manifest_entries: u64) -> u64 {
    match origin {
        HoldOrigin::ServerRescan | HoldOrigin::ClientRescan => {
            SERVER_RESCAN_FLOOR.max(manifest_entries / 10)
        }
        HoldOrigin::InboundLedger => {
            INBOUND_LEDGER_FLOOR.max(manifest_entries / 5)
        }
    }
}

/// True when `delete_count` deletes trip the wire for `origin`.
pub fn trips(origin: HoldOrigin, manifest_entries: u64, delete_count: u64) -> bool {
    delete_count > 0 && delete_count >= threshold(origin, manifest_entries)
}

/// Deterministic hold id from `(share_id, origin, sorted paths)`.
pub fn hold_id(share_id: &str, origin: HoldOrigin, paths: &[PathBuf]) -> String {
    let mut sorted: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    sorted.sort();
    sorted.dedup();
    let mut h = blake3::Hasher::new();
    h.update(share_id.as_bytes());
    h.update(b"\0");
    h.update(origin.as_str().as_bytes());
    for p in &sorted {
        h.update(b"\0");
        h.update(p.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

pub fn sample_of(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut sorted: Vec<PathBuf> = paths.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted.truncate(SAMPLE_MAX);
    sorted
}

/// Count deletes in inbound ledger DTOs: only tombstones (`alive == false`).
pub fn inbound_delete_entries(entries: &[TombstoneDto]) -> Vec<&TombstoneDto> {
    entries.iter().filter(|e| !e.alive).collect()
}

/// Split paths into chunks of `RESOLVED_CHUNK` for `TripwireResolved`.
pub fn chunk_paths(paths: &[PathBuf]) -> Vec<Vec<PathBuf>> {
    if paths.is_empty() {
        return vec![Vec::new()];
    }
    paths.chunks(RESOLVED_CHUNK).map(|c| c.to_vec()).collect()
}

/// A hold record kept in memory by the server.
#[derive(Debug, Clone)]
pub struct HoldRecord {
    pub hold_id: String,
    pub share_id: String,
    pub origin: HoldOrigin,
    pub count: u64,
    pub paths: Vec<PathBuf>,
    pub sample: Vec<PathBuf>,
    pub fingerprint: Option<String>,
    pub node_id: Option<String>,
    pub bound_user: Option<String>,
    pub created_ms: u64,
    /// Set when the admin resolves the hold. Kept so a reconnect/re-report
    /// receives the same resolution instead of creating a fresh active hold.
    pub resolution: Option<HoldDecision>,
    /// Held inbound-ledger tombstone DTOs (server side, inbound origin).
    pub ledger_entries: Vec<TombstoneDto>,
    /// Held inbound Delete action batches `(paths, deleted_at_ms, deleter)`.
    pub held_deletes: Vec<(Vec<PathBuf>, u64, String)>,
}

impl HoldRecord {
    pub fn is_active(&self) -> bool {
        self.resolution.is_none()
    }

    pub fn active_paths(&self) -> Vec<PathBuf> {
        self.paths.clone()
    }
}

#[derive(Debug, Clone, Default)]
pub struct HoldRegistry {
    holds: HashMap<String, HoldRecord>,
}

impl HoldRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or update a hold. If an entry with the same deterministic
    /// hold id exists its resolution/held entries are preserved.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        share_id: &str,
        origin: HoldOrigin,
        paths: Vec<PathBuf>,
        count: u64,
        sample: Vec<PathBuf>,
        fingerprint: Option<String>,
        node_id: Option<String>,
        bound_user: Option<String>,
    ) -> &HoldRecord {
        let sorted: Vec<PathBuf> = {
            let mut v = paths.clone();
            v.sort();
            v.dedup();
            v
        };
        let id = hold_id(share_id, origin, &sorted);
        self.register_with_id(
            &id,
            share_id,
            origin,
            paths,
            count,
            sample,
            fingerprint,
            node_id,
            bound_user,
        )
    }

    /// Register under a wire-supplied deterministic hold id (client-rescan
    /// reports carry only a sample, so the id comes from the reporting client).
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_id(
        &mut self,
        id: &str,
        share_id: &str,
        origin: HoldOrigin,
        paths: Vec<PathBuf>,
        count: u64,
        sample: Vec<PathBuf>,
        fingerprint: Option<String>,
        node_id: Option<String>,
        bound_user: Option<String>,
    ) -> &HoldRecord {
        let mut sorted = paths.clone();
        sorted.sort();
        sorted.dedup();
        let entry = self.holds.entry(id.to_string()).or_insert_with(|| HoldRecord {
            hold_id: id.to_string(),
            share_id: share_id.to_string(),
            origin,
            count,
            paths: sorted.clone(),
            sample: if sample.is_empty() {
                sample_of(&sorted)
            } else {
                sample
            },
            fingerprint: fingerprint.clone(),
            node_id: node_id.clone(),
            bound_user: bound_user.clone(),
            created_ms: crate::ledger::now_ms(),
            resolution: None,
            ledger_entries: Vec::new(),
            held_deletes: Vec::new(),
        });
        // Refresh metadata on re-detection; preserve resolution + held data.
        entry.count = entry.count.max(count);
        if entry.paths.is_empty() {
            entry.paths = sorted;
        }
        if entry.sample.is_empty() {
            entry.sample = sample_of(&entry.paths);
        }
        if fingerprint.is_some() {
            entry.fingerprint = fingerprint;
        }
        if node_id.is_some() {
            entry.node_id = node_id;
        }
        if bound_user.is_some() {
            entry.bound_user = bound_user;
        }
        entry
    }

    pub fn get(&self, hold_id: &str) -> Option<&HoldRecord> {
        self.holds.get(hold_id)
    }

    pub fn get_mut(&mut self, hold_id: &str) -> Option<&mut HoldRecord> {
        self.holds.get_mut(hold_id)
    }

    pub fn list(&self, share_id: &str) -> Vec<&HoldRecord> {
        let mut out: Vec<&HoldRecord> = self
            .holds
            .values()
            .filter(|h| h.share_id == share_id && h.is_active())
            .collect();
        out.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.hold_id.cmp(&b.hold_id)));
        out
    }

    pub fn list_all(&self, share_id: &str) -> Vec<&HoldRecord> {
        let mut out: Vec<&HoldRecord> = self
            .holds
            .values()
            .filter(|h| h.share_id == share_id)
            .collect();
        out.sort_by(|a, b| a.hold_id.cmp(&b.hold_id));
        out
    }

    pub fn set_resolution(
        &mut self,
        hold_id: &str,
        decision: HoldDecision,
    ) -> Option<&HoldRecord> {
        let rec = self.holds.get_mut(hold_id)?;
        rec.resolution = Some(decision);
        Some(rec)
    }

    pub fn active_paths(&self, share_id: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for h in self.holds.values() {
            if h.share_id == share_id && h.is_active() {
                out.extend(h.paths.iter().cloned());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn active_paths_for_origin(
        &self,
        share_id: &str,
        origin: HoldOrigin,
    ) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for h in self.holds.values() {
            if h.share_id == share_id && h.origin == origin && h.is_active() {
                out.extend(h.paths.iter().cloned());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Pending (unresolved) inbound-ledger holds for a share.
    pub fn active_inbound_paths(&self, share_id: &str) -> Vec<PathBuf> {
        self.active_paths_for_origin(share_id, HoldOrigin::InboundLedger)
    }

    /// Stash inbound `Delete` action paths held by an active inbound-ledger
    /// hold. Returns the paths that were absorbed by a hold (caller applies
    /// the rest).
    pub fn absorb_inbound_delete(
        &mut self,
        share_id: &str,
        paths: &[PathBuf],
        deleted_at_ms: u64,
        deleter: &str,
    ) -> Vec<PathBuf> {
        let mut absorbed = Vec::new();
        for hold in self.holds.values_mut() {
            if hold.share_id != share_id
                || hold.origin != HoldOrigin::InboundLedger
                || !hold.is_active()
            {
                continue;
            }
            let mut matched = Vec::new();
            for p in paths {
                if hold
                    .paths
                    .iter()
                    .any(|h| p == h || p.starts_with(h) || h.starts_with(p))
                {
                    matched.push(p.clone());
                }
            }
            if matched.is_empty() {
                continue;
            }
            hold.held_deletes
                .push((matched.clone(), deleted_at_ms, deleter.to_string()));
            absorbed.extend(matched);
        }
        absorbed.sort();
        absorbed.dedup();
        absorbed
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_tripwire.rs"]
mod tests;
