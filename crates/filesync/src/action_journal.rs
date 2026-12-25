//! Persistent journal of user actions captured while the client is
//! disconnected (or in flight). Client-only.
//!
//! - File: `<root>/.bh_filesync/action-journal.jsonl`, one JSON record per
//!   line, fsynced per append. Records are either entries
//!   (`{seq, op, path, to?, action_ms}`) or acknowledgements (`{ack}`).
//! - Metadata only: upsert entries carry no bytes; content is read at drain.
//! - Entries are applied in `seq` order and coalesced on append and on
//!   replay with identical rules, so replay reproduces the live state.
//! - An entry leaves the journal only once the peer acknowledged a batch
//!   that contains it (`ack`). Re-sending an unacked entry is idempotent.
//! - A torn tail or unparsable line is skipped; the file is backed up to
//!   `action-journal.corrupt-<ts>.jsonl` and rewritten compacted.

use crate::ledger::now_ms;
use crate::protocol::BH_DIR;
use bytehive_core::safefs::{RelPath, SafeRoot};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// File name of the action journal inside `<root>/.bh_filesync`.
pub const JOURNAL_FILE_NAME: &str = "action-journal.jsonl";
/// Rewrite the file once it holds at least this many records.
const COMPACT_MIN_LINES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalOp {
    Upsert,
    Delete,
    Rename { to: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: u64,
    pub op: JournalOp,
    /// Path for upsert/delete; source path for rename.
    pub path: PathBuf,
    /// Wall-clock time of the user action (event receipt), in ms.
    pub action_ms: u64,
    /// Hash the edit was based on (lowercase hex on disk); `None` when no
    /// baseline is known or for entries that carry no content (delete/rename).
    pub base_hash: Option<[u8; 32]>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Ack {
        ack: u64,
    },
    Entry {
        seq: u64,
        op: String,
        path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<PathBuf>,
        action_ms: u64,
        /// Lowercase hex of the 32-byte base hash (absent for legacy entries).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_hash: Option<String>,
    },
}

impl JournalEntry {
    fn to_line(&self) -> Line {
        let (op, to) = match &self.op {
            JournalOp::Upsert => ("upsert", None),
            JournalOp::Delete => ("delete", None),
            JournalOp::Rename { to } => ("rename", Some(to.clone())),
        };
        Line::Entry {
            seq: self.seq,
            op: op.to_string(),
            path: self.path.clone(),
            to,
            action_ms: self.action_ms,
            base_hash: self.base_hash.map(|h| crate::hex(&h)),
        }
    }
}

#[derive(Default)]
struct State {
    file: Option<File>,
    entries: BTreeMap<u64, JournalEntry>,
    /// Index: `entry.path` -> seqs.
    by_path: BTreeMap<PathBuf, BTreeSet<u64>>,
    /// Index: rename target -> seqs.
    by_to: BTreeMap<PathBuf, BTreeSet<u64>>,
    acked: u64,
    next_seq: u64,
    lines_on_disk: usize,
}

/// Append-only, fsynced journal of pending user actions for one sync root.
pub struct ActionJournal {
    root: PathBuf,
    path: PathBuf,
    state: Mutex<State>,
}

fn journal_rel() -> RelPath {
    RelPath::parse(&format!("{BH_DIR}/{JOURNAL_FILE_NAME}")).expect("static journal path")
}

fn bh_dir_rel() -> RelPath {
    RelPath::parse(BH_DIR).expect("static bh dir")
}

fn under(index: &BTreeMap<PathBuf, BTreeSet<u64>>, prefix: &Path) -> Vec<u64> {
    let mut out = Vec::new();
    for (_, seqs) in index
        .range(prefix.to_path_buf()..)
        .take_while(|(k, _)| k.starts_with(prefix))
    {
        out.extend(seqs.iter().copied());
    }
    out
}

fn exact(index: &BTreeMap<PathBuf, BTreeSet<u64>>, path: &Path) -> Vec<u64> {
    index
        .get(path)
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default()
}

impl State {
    fn insert(&mut self, e: JournalEntry) {
        self.by_path
            .entry(e.path.clone())
            .or_default()
            .insert(e.seq);
        if let JournalOp::Rename { to } = &e.op {
            self.by_to.entry(to.clone()).or_default().insert(e.seq);
        }
        self.next_seq = self.next_seq.max(e.seq + 1);
        self.entries.insert(e.seq, e);
    }

    fn remove(&mut self, seq: u64) -> Option<JournalEntry> {
        let e = self.entries.remove(&seq)?;
        drop_index(&mut self.by_path, &e.path, seq);
        if let JournalOp::Rename { to } = &e.op {
            drop_index(&mut self.by_to, to, seq);
        }
        Some(e)
    }

    fn ack_local(&mut self, upto: u64) {
        let victims: Vec<u64> = self.entries.range(..=upto).map(|(s, _)| *s).collect();
        for seq in victims {
            self.remove(seq);
        }
        self.acked = self.acked.max(upto);
        self.next_seq = self.next_seq.max(upto + 1);
    }

    /// Apply one entry with the coalescing rules (shared by append & replay).
    fn apply(&mut self, new: JournalEntry) {
        match &new.op {
            JournalOp::Upsert => {
                let same_path = exact(&self.by_path, &new.path);
                let first_base = same_path
                    .iter()
                    .filter(|s| {
                        matches!(
                            self.entries.get(s).map(|e| &e.op),
                            Some(JournalOp::Upsert)
                        )
                    })
                    .find_map(|s| self.entries.get(s).and_then(|e| e.base_hash))
                    .or(new.base_hash);
                let drop: Vec<u64> = same_path
                    .into_iter()
                    .filter(|s| {
                        matches!(
                            self.entries.get(s).map(|e| &e.op),
                            Some(JournalOp::Upsert | JournalOp::Delete)
                        )
                    })
                    .collect();
                for s in drop {
                    self.remove(s);
                }
                let mut merged = new;
                merged.base_hash = first_base;
                self.insert(merged);
            }
            JournalOp::Delete => {
                let mut victims: BTreeSet<u64> = under(&self.by_path, &new.path)
                    .into_iter()
                    .collect();
                victims.extend(under(&self.by_to, &new.path));
                for seq in victims {
                    let Some(v) = self.entries.get(&seq).cloned() else {
                        continue;
                    };
                    match &v.op {
                        JournalOp::Upsert | JournalOp::Delete => {
                            self.remove(seq);
                        }
                        JournalOp::Rename { to } => {
                            let from_in = v.path.starts_with(&new.path);
                            let to_in = to.starts_with(&new.path);
                            match (from_in, to_in) {
                                (true, true) => {
                                    self.remove(seq);
                                }
                                (true, false) => {
                                    // Source is deleted, content lives on at `to`.
                                    let to = to.clone();
                                    self.remove(seq);
                                    self.insert(JournalEntry {
                                        seq,
                                        op: JournalOp::Upsert,
                                        path: to,
                                        action_ms: v.action_ms,
                                        base_hash: None,
                                    });
                                }
                                (false, true) => {
                                    // Target is deleted; the source still exists remotely.
                                    self.remove(seq);
                                    self.insert(JournalEntry {
                                        seq,
                                        op: JournalOp::Delete,
                                        path: v.path.clone(),
                                        action_ms: v.action_ms,
                                        base_hash: None,
                                    });
                                }
                                (false, false) => {}
                            }
                        }
                    }
                }
                self.insert(new);
            }
            JournalOp::Rename { .. } => {
                let drop: Vec<u64> = exact(&self.by_path, &new.path)
                    .into_iter()
                    .filter(|s| {
                        matches!(
                            self.entries.get(s).map(|e| &e.op),
                            Some(JournalOp::Upsert)
                        )
                    })
                    .collect();
                for s in drop {
                    self.remove(s);
                }
                if let JournalOp::Rename { to } = &new.op {
                    let to = to.clone();
                    let drop_to: Vec<u64> = exact(&self.by_path, &to)
                        .into_iter()
                        .filter(|s| {
                            matches!(
                                self.entries.get(s).map(|e| &e.op),
                                Some(JournalOp::Upsert | JournalOp::Delete)
                            )
                        })
                        .collect();
                    for s in drop_to {
                        self.remove(s);
                    }
                }
                self.insert(new);
            }
        }
    }

    fn apply_line(&mut self, line: Line) -> bool {
        match line {
            Line::Ack { ack } => {
                self.ack_local(ack);
                true
            }
            Line::Entry {
                seq,
                op,
                path,
                to,
                action_ms,
                base_hash,
            } => {
                let op = match (op.as_str(), to) {
                    ("upsert", _) => JournalOp::Upsert,
                    ("delete", _) => JournalOp::Delete,
                    ("rename", Some(to)) => JournalOp::Rename { to },
                    _ => return false,
                };
                let base_hash = match base_hash {
                    Some(h) => match crate::parse_hex_hash(&h) {
                        Some(b) => Some(b),
                        None => return false,
                    },
                    None => None,
                };
                self.apply(JournalEntry {
                    seq,
                    op,
                    path,
                    action_ms,
                    base_hash,
                });
                true
            }
        }
    }
}

fn drop_index(index: &mut BTreeMap<PathBuf, BTreeSet<u64>>, key: &Path, seq: u64) {
    if let Some(set) = index.get_mut(key) {
        set.remove(&seq);
        if set.is_empty() {
            index.remove(key);
        }
    }
}

impl ActionJournal {
    /// Open (or create) the journal for `root`, replaying existing records.
    /// Never fails: unreadable or torn data is backed up and skipped.
    pub fn open(root: &Path) -> Self {
        let mut path = root.to_path_buf();
        for c in Path::new(BH_DIR).components() {
            if let std::path::Component::Normal(p) = c {
                path.push(p);
            }
        }
        path.push(JOURNAL_FILE_NAME);
        let mut st = State {
            next_seq: 1,
            ..State::default()
        };
        let safe = SafeRoot::open(root).ok();
        let mut raw = String::new();
        let mut damaged = false;
        if let Some(s) = &safe {
            if let Ok(data) = s.read_to_string(&journal_rel()) {
                damaged = !data.is_empty() && !data.ends_with('\n');
                let mut lines: Vec<&str> = data.split('\n').collect();
                // The last element is either "" (clean EOF) or the torn tail.
                lines.pop();
                for line in lines {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Line>(line) {
                        Ok(l) => {
                            if !st.apply_line(l) {
                                damaged = true;
                            }
                        }
                        Err(_) => damaged = true,
                    }
                    st.lines_on_disk += 1;
                }
                raw = data;
            }
        }
        let journal = Self {
            root: root.to_path_buf(),
            path,
            state: Mutex::new(st),
        };
        if damaged {
            let backup_name = format!("action-journal.corrupt-{}.jsonl", now_ms());
            let mut backup = root.to_path_buf();
            for c in Path::new(BH_DIR).components() {
                if let std::path::Component::Normal(p) = c {
                    backup.push(p);
                }
            }
            backup.push(&backup_name);
            if let (Some(s), Ok(brel)) = (
                &safe,
                RelPath::parse(&format!("{BH_DIR}/{backup_name}")),
            ) {
                let _ = s.write_atomic(&brel, raw.as_bytes());
            }
            log::warn!(
                "action journal: damaged records at {:?}; backed up to {:?}",
                journal.path,
                backup
            );
            let mut st = journal.state.lock();
            if let Err(e) = write_compacted(&journal, &mut st) {
                log::warn!("action journal: compaction after damage failed: {e}");
            }
        }
        journal
    }

    /// Path of the journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when no unacknowledged entries remain.
    pub fn is_empty(&self) -> bool {
        self.state.lock().entries.is_empty()
    }

    /// Number of unacknowledged (coalesced) entries.
    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    /// Highest sequence number acknowledged by the peer so far.
    pub fn acked_upto(&self) -> u64 {
        self.state.lock().acked
    }

    /// Unacknowledged entries in sequence order.
    pub fn snapshot(&self) -> Vec<JournalEntry> {
        self.state.lock().entries.values().cloned().collect()
    }

    /// Record a create/modify of `path` at `action_ms` with the optional
    /// content hash it was based on.
    pub fn upsert(&self, path: PathBuf, action_ms: u64, base_hash: Option<[u8; 32]>) -> io::Result<()> {
        self.append(JournalOp::Upsert, path, action_ms, base_hash)
    }

    /// Record a removal of `path` (and, implicitly, its subtree) at `action_ms`.
    pub fn delete(&self, path: PathBuf, action_ms: u64) -> io::Result<()> {
        self.append(JournalOp::Delete, path, action_ms, None)
    }

    /// Record `from` renamed to `to` at `action_ms`. When `from` had a pending
    /// upsert (content not yet sent), that content is re-recorded at `to`.
    pub fn rename(&self, from: PathBuf, to: PathBuf, action_ms: u64) -> io::Result<()> {
        let mut st = self.state.lock();
        let had_upsert = exact(&st.by_path, &from).iter().any(|s| {
            matches!(
                st.entries.get(s).map(|e| &e.op),
                Some(JournalOp::Upsert)
            )
        });
        let seq = st.next_seq;
        let entry = JournalEntry {
            seq,
            op: JournalOp::Rename { to: to.clone() },
            path: from,
            action_ms,
            base_hash: None,
        };
        append_line(self, &mut st, &entry.to_line())?;
        st.apply(entry);
        if had_upsert {
            let seq = st.next_seq;
            let entry = JournalEntry {
                seq,
                op: JournalOp::Upsert,
                path: to,
                action_ms,
                base_hash: None,
            };
            append_line(self, &mut st, &entry.to_line())?;
            st.apply(entry);
        }
        maybe_compact(self, &mut st);
        Ok(())
    }

    /// Drop all pending entries at or under `prefix` (narrowing / tripwire
    /// discard / permission-denied ack) and rewrite the journal. Returns the
    /// number of entries removed. No tombstone is created.
    pub fn forget_prefix(&self, prefix: &Path) -> io::Result<usize> {
        let mut st = self.state.lock();
        let victims: Vec<u64> = st
            .entries
            .values()
            .filter(|e| {
                e.path == prefix
                    || e.path.starts_with(prefix)
                    || matches!(&e.op, JournalOp::Rename { to } if to == prefix || to.starts_with(prefix))
            })
            .map(|e| e.seq)
            .collect();
        let removed = victims.len();
        for seq in victims {
            st.remove(seq);
        }
        if removed > 0 {
            write_compacted(self, &mut st)?;
        }
        Ok(removed)
    }

    /// Drop exact pending entries for `paths` (plus anything under them).
    pub fn forget_paths(&self, paths: &[PathBuf]) -> io::Result<usize> {
        let mut total = 0usize;
        for p in paths {
            total += self.forget_prefix(p)?;
        }
        Ok(total)
    }

    /// Drop every pending entry (quarantine reset) and rewrite the journal.
    pub fn clear_all(&self) -> io::Result<usize> {
        let mut st = self.state.lock();
        let removed = st.entries.len();
        st.entries.clear();
        st.by_path.clear();
        st.by_to.clear();
        st.acked = 0;
        st.next_seq = 1;
        if removed > 0 || st.lines_on_disk > 0 {
            write_compacted(self, &mut st)?;
        }
        Ok(removed)
    }

    /// Mark entries up to and including `upto_seq` as delivered and applied
    /// by the peer. Entries recorded after the batch started survive.
    pub fn ack(&self, upto_seq: u64) -> io::Result<()> {
        let mut st = self.state.lock();
        if upto_seq <= st.acked {
            st.ack_local(upto_seq);
            return Ok(());
        }
        append_line(self, &mut st, &Line::Ack { ack: upto_seq })?;
        st.ack_local(upto_seq);
        maybe_compact(self, &mut st);
        Ok(())
    }

    fn append(
        &self,
        op: JournalOp,
        path: PathBuf,
        action_ms: u64,
        base_hash: Option<[u8; 32]>,
    ) -> io::Result<()> {
        let mut st = self.state.lock();
        let entry = JournalEntry {
            seq: st.next_seq,
            op,
            path,
            action_ms,
            base_hash,
        };
        append_line(self, &mut st, &entry.to_line())?;
        st.apply(entry);
        maybe_compact(self, &mut st);
        Ok(())
    }
}

/// Rewrite the file once superseded and acked records accumulate, so a long
/// disconnected session does not grow it without bound.
fn maybe_compact(journal: &ActionJournal, st: &mut State) {
    if st.lines_on_disk >= COMPACT_MIN_LINES {
        if let Err(e) = write_compacted(journal, st) {
            log::warn!("action journal: compaction failed: {e}");
        }
    }
}

fn append_line(journal: &ActionJournal, st: &mut State, line: &Line) -> io::Result<()> {
    if st.file.is_none() {
        let safe = SafeRoot::open(&journal.root)?;
        safe.create_dir_all(&bh_dir_rel())?;
        st.file = Some(safe.open_append_create(&journal_rel())?);
    }
    let mut raw = serde_json::to_string(line)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    raw.push('\n');
    let file = st.file.as_mut().expect("journal file opened above");
    file.write_all(raw.as_bytes())?;
    file.sync_data()?;
    st.lines_on_disk += 1;
    Ok(())
}

/// Rewrite the journal atomically: the acked marker, then pending entries
/// in sequence order. Replaying the result yields the same pending set.
fn write_compacted(journal: &ActionJournal, st: &mut State) -> io::Result<()> {
    let mut out = String::new();
    if st.acked > 0 {
        out.push_str(
            &serde_json::to_string(&Line::Ack { ack: st.acked })
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        out.push('\n');
    }
    let mut lines = usize::from(st.acked > 0);
    for e in st.entries.values() {
        out.push_str(
            &serde_json::to_string(&e.to_line())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        );
        out.push('\n');
        lines += 1;
    }
    let safe = SafeRoot::open(&journal.root)?;
    safe.create_dir_all(&bh_dir_rel())?;
    safe.write_atomic(&journal_rel(), out.as_bytes())?;
    st.file = None;
    st.lines_on_disk = lines;
    Ok(())
}
