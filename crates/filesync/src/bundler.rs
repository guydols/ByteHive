use crate::protocol::*;
use crate::sync_engine::SyncEngine;
use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot, SafeMetadata};
use crossbeam_channel::Sender;
use log::{debug, warn};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);


fn next_bundle_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn modified_ms(meta: &SafeMetadata) -> u64 {
    meta.modified_ms
}

fn rel_from_path(p: &Path) -> Option<RelPath> {
    let rp = RelPath::new(p).ok()?;
    if rp
        .as_path()
        .components()
        .any(|c| matches!(c, Component::Normal(part) if part == ".bh_filesync"))
    {
        return None;
    }
    Some(rp)
}

/// `stamp(rel_path, modified_ms)` gives each streamed file its action stamp:
/// `None` for a catch-up transfer, `Some` for a live action.
/// `base(rel_path)` gives the hash the sender's edit was based on.
pub fn stream_messages(
    root: &Path,
    rel_paths: &[PathBuf],
    tx: &Sender<Message>,
    engine: Option<Arc<SyncEngine>>,
    stamp: &(dyn Fn(&Path, u64) -> Option<u64> + Send + Sync),
    base: &(dyn Fn(&Path) -> Option<[u8; 32]> + Send + Sync),
) {
    debug!(
        "bundler: stream_messages starting — {} path(s) from {:?}",
        rel_paths.len(),
        root
    );
    let mut cur: Vec<FileData> = Vec::new();
    let mut cur_bytes: usize = 0;
    let safe = match SafeRoot::open(root) {
        Ok(s) => s,
        Err(e) => {
            warn!("bundler: cannot open safe root {root:?}: {e}");
            return;
        }
    };

    for rel in rel_paths {
        let Some(rp) = rel_from_path(rel) else {
            warn!("bundler: rejecting unsafe path {rel:?}");
            continue;
        };
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => {
                // Transient temp files (git/cargo/editor atomic writes) can
                // vanish between watcher capture and bundling; skip quietly.
                debug!("bundler: skipping vanished path {rel:?}");
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!("bundler: skipping vanished path {rel:?}: {e}");
                continue;
            }
            Err(e) => {
                warn!("bundler: metadata({rel:?}): {e}");
                continue;
            }
        };
        if meta.kind == EntryKind::Symlink || (!meta.is_dir() && !meta.is_file()) {
            debug!("bundler: skipping non-regular entry {rel:?}");
            continue;
        }

        if meta.is_dir() {
            cur.push(FileData {
                metadata: FileMetadata {
                    rel_path: rel.clone(),
                    size: 0,
                    hash: [0u8; 32],
                    modified_ms: modified_ms(&meta),
                    change_sequence: engine
                        .as_ref()
                        .map(|e| e.record_file_change(rel))
                        .unwrap_or(0),
                    is_dir: true,
                },
                content: Vec::new(),
                action_ms: stamp(rel, modified_ms(&meta)),
                base_hash: None,
            });
            continue;
        }

        if meta.size >= LARGE_FILE_THRESHOLD as u64 {
            debug!(
                "bundler: {:?} is large ({} B >= threshold {} B), streaming directly",
                rel,
                meta.size,
                LARGE_FILE_THRESHOLD
            );
            flush_bundle(&mut cur, &mut cur_bytes, tx);

            if let Err(e) =
                stream_large_file(&safe, rel, &rp, &meta, tx, engine.clone(), stamp, base)
            {
                warn!("large-file stream({rel:?}): {e}");
            }
            continue;
        }

        let content = match safe.read(&rp) {
            Ok(c) => c,
            Err(e) => {
                warn!("read({rel:?}): {e}");
                continue;
            }
        };
        let size = content.len();
        let hash: [u8; 32] = blake3::hash(&content).into();

        if !cur.is_empty() && (cur.len() >= BUNDLE_MAX_FILES || cur_bytes + size > BUNDLE_MAX_BYTES)
        {
            flush_bundle(&mut cur, &mut cur_bytes, tx);
        }

        cur_bytes += size;
        cur.push(FileData {
            metadata: FileMetadata {
                rel_path: rel.clone(),
                size: size as u64,
                hash,
                modified_ms: modified_ms(&meta),
                change_sequence: engine
                    .as_ref()
                    .map(|e| e.record_file_change(rel))
                    .unwrap_or(0),
                is_dir: false,
            },
            content,
            action_ms: stamp(rel, modified_ms(&meta)),
            base_hash: base(rel),
        });
    }

    flush_bundle(&mut cur, &mut cur_bytes, tx);
}

fn flush_bundle(cur: &mut Vec<FileData>, cur_bytes: &mut usize, tx: &Sender<Message>) {
    if cur.is_empty() {
        return;
    }
    let file_count = cur.iter().filter(|f| !f.metadata.is_dir).count();
    let dir_count = cur.iter().filter(|f| f.metadata.is_dir).count();
    let id = next_bundle_id();
    debug!(
        "bundler: flush_bundle id={} files={} dirs={} size={} B",
        id, file_count, dir_count, cur_bytes
    );
    let bundle = Message::Bundle(FileBundle {
        files: std::mem::take(cur),
        bundle_id: id,
    });
    *cur_bytes = 0;

    let _ = tx.send(bundle);
}

fn stream_large_file(
    safe: &SafeRoot,
    rel: &PathBuf,
    rp: &RelPath,
    meta: &SafeMetadata,
    tx: &Sender<Message>,
    engine: Option<Arc<SyncEngine>>,
    stamp: &(dyn Fn(&Path, u64) -> Option<u64> + Send + Sync),
    base: &(dyn Fn(&Path) -> Option<[u8; 32]> + Send + Sync),
) -> std::io::Result<()> {
    let file_size = meta.size;
    let total_chunks = ((file_size as usize + FILE_CHUNK_SIZE - 1) / FILE_CHUNK_SIZE).max(1) as u32;
    let mms = modified_ms(meta);

    debug!(
        "bundler: large file {:?} — size={} B total_chunks={} chunk_size={} B",
        rel, file_size, total_chunks, FILE_CHUNK_SIZE
    );

    let hash_start = std::time::Instant::now();
    let final_hash: [u8; 32] = {
        let (_, h) = crate::manifest::hash_file_safe(safe, rp)?;
        h
    };
    debug!(
        "bundler: large file {:?} hash computed in {}ms",
        rel,
        hash_start.elapsed().as_millis()
    );

    debug!("bundler: sending LargeFileStart for {:?}", rel);
    tx.send(Message::LargeFileStart {
        metadata: FileMetadata {
            rel_path: rel.clone(),
            size: file_size,
            hash: final_hash,
            modified_ms: mms,
            change_sequence: engine
                .as_ref()
                .map(|e| e.record_file_change(rel))
                .unwrap_or(0),
            is_dir: false,
        },
        total_chunks,
        action_ms: stamp(rel, mms),
        base_hash: base(rel),
    })
    .ok();

    let mut file = std::io::BufReader::with_capacity(FILE_CHUNK_SIZE, safe.open_read(rp)?);
    let mut chunk_index: u32 = 0;
    let send_start = std::time::Instant::now();

    loop {
        let mut data = vec![0u8; FILE_CHUNK_SIZE];
        let mut filled = 0;
        while filled < FILE_CHUNK_SIZE {
            let n = file.read(&mut data[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        data.truncate(filled);

        debug!(
            "bundler: sending LargeFileChunk {:?} chunk={}/{} size={} B",
            rel,
            chunk_index,
            total_chunks - 1,
            filled
        );
        tx.send(Message::LargeFileChunk {
            path: rel.clone(),
            chunk_index,
            data,
        })
        .ok();

        chunk_index += 1;
    }

    debug!(
        "bundler: sending LargeFileEnd {:?} — {} chunk(s) queued in {}ms",
        rel,
        chunk_index,
        send_start.elapsed().as_millis()
    );
    tx.send(Message::LargeFileEnd {
        path: rel.clone(),
        final_hash,
    })
    .ok();

    Ok(())
}
