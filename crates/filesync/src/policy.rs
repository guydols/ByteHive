//! Client-side per-share path policy derived from `ShareBound.regions`.
//!
//! * Full (root editor) — existing behaviour.
//! * Read-only / mixed — paths below Editor are never recorded in the
//!   journal, never uploaded and use server-wins reconciliation.

use bytehive_core::shares::Role;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPolicy {
    /// Effective regions (`prefix -> role`) from the server, longest first.
    regions: Vec<(String, Role)>,
    /// Prefixes whose access was narrowed away in `AccessChanged`.
    detached: HashSet<String>,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self {
            // Legacy/standalone engines behave as full editor shares.
            regions: vec![(String::new(), Role::Editor)],
            detached: HashSet::new(),
        }
    }
}

fn normalize_prefix(prefix: &str) -> String {
    prefix
        .trim()
        .trim_matches('/')
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/")
}

impl PathPolicy {
    pub fn from_regions(regions: Vec<(String, Role)>) -> Self {
        let mut normalized: Vec<(String, Role)> = regions
            .into_iter()
            .map(|(p, r)| (normalize_prefix(&p), r))
            .collect();
        normalized.sort_by(|a, b| {
            let da = if a.0.is_empty() { 0 } else { a.0.split('/').count() };
            let db = if b.0.is_empty() { 0 } else { b.0.split('/').count() };
            db.cmp(&da).then_with(|| a.0.cmp(&b.0))
        });
        Self {
            regions: normalized,
            detached: HashSet::new(),
        }
    }

    pub fn full_editor() -> Self {
        Self::default()
    }

    pub fn regions(&self) -> &[(String, Role)] {
        &self.regions
    }

    pub fn detached(&self) -> &HashSet<String> {
        &self.detached
    }

    pub fn is_detached(&self) -> bool {
        !self.detached.is_empty()
    }

    fn path_str(path: &Path) -> Option<String> {
        let mut parts = Vec::new();
        for c in path.components() {
            match c {
                Component::Normal(p) => parts.push(p.to_string_lossy().into_owned()),
                _ => return None,
            }
        }
        Some(parts.join("/"))
    }

    fn prefix_matches(prefix: &str, path: &str) -> bool {
        if prefix.is_empty() {
            true
        } else if path == prefix {
            true
        } else {
            path.strip_prefix(prefix)
                .map(|rest| rest.starts_with('/'))
                .unwrap_or(false)
        }
    }

    /// Effective role at `path` (longest-prefix wins, default `None`).
    pub fn role_at(&self, path: &Path) -> Role {
        let Some(s) = Self::path_str(path) else {
            return Role::None;
        };
        for (prefix, role) in &self.regions {
            if Self::prefix_matches(prefix, &s) {
                return *role;
            }
        }
        Role::None
    }

    pub fn can_write(&self, path: &Path) -> bool {
        self.role_at(path) == Role::Editor
    }

    pub fn can_read(&self, path: &Path) -> bool {
        self.role_at(path).can_read()
    }

    /// Root editor whole share (existing behaviour).
    pub fn is_full(&self) -> bool {
        self.regions
            .iter()
            .any(|(p, r)| p.is_empty() && *r == Role::Editor)
    }

    /// True when no visible region allows editing (pure read-only share).
    pub fn is_read_only(&self) -> bool {
        !self.is_full() && !self.regions.iter().any(|(_, r)| *r == Role::Editor)
    }

    pub fn has_editor(&self) -> bool {
        self.is_full() || self.regions.iter().any(|(_, r)| *r == Role::Editor)
    }

    /// Apply an `AccessChanged` update. Returns the prefixes that lost all
    /// visibility (forget + Detached). Never deletes local files.
    pub fn apply_changed(&mut self, new_regions: Vec<(String, Role)>) -> Vec<String> {
        let old = self.regions.clone();
        let new_policy = Self::from_regions(new_regions);
        let mut lost: Vec<String> = Vec::new();
        for (prefix, old_role) in &old {
            if !old_role.can_read() {
                continue;
            }
            let still = new_policy
                .regions
                .iter()
                .any(|(p, r)| r.can_read() && Self::prefix_matches(p, prefix));
            if !still {
                lost.push(prefix.clone());
                self.detached.insert(if prefix.is_empty() {
                    "/".to_string()
                } else {
                    prefix.clone()
                });
            }
        }
        lost.sort();
        lost.dedup();
        self.regions = new_policy.regions;
        lost
    }

    pub fn mark_detached(&mut self, prefix: &str) {
        self.detached.insert(if prefix.is_empty() {
            "/".to_string()
        } else {
            prefix.to_string()
        });
    }

    /// Paths in `manifest_paths` that are readable now but were dropped by
    /// narrowing: any path whose new role is `None` while old policy could
    /// read it. Used to compute the exact forget set for narrowing.
    pub fn narrowed_paths<'a>(
        old: &PathPolicy,
        new: &PathPolicy,
        paths: impl IntoIterator<Item = &'a PathBuf>,
    ) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = paths
            .into_iter()
            .filter(|p| old.can_read(p) && !new.can_read(p))
            .cloned()
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub fn role_of_prefix(&self, prefix: &str) -> Role {
        let norm = normalize_prefix(prefix);
        for (p, r) in &self.regions {
            if *p == norm {
                return *r;
            }
        }
        Role::None
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_policy.rs"]
mod tests;
