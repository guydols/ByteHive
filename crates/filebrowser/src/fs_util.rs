use bytehive_core::HttpResponse;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

/// Guardrails for zip downloads. A 504 from a reverse proxy almost always
/// means the request buffered for longer than the proxy's timeout, so fail
/// fast with a clear 400 instead of OOMing or hanging.
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
/// Max files inside a single generated zip (pre-scan estimate).
pub const MAX_ZIP_FILE_COUNT: usize = 5_000;
/// Cap for recursive `dir_size` walks so a huge tree can't stall `ls`.
pub const DIR_SIZE_MAX_ENTRIES: usize = 20_000;

pub fn resolve(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim_start_matches('/').replace('\\', "/");

    for component in Path::new(&rel).components() {
        match component {
            Component::ParentDir => return Err("path traversal not allowed".into()),
            Component::Prefix(_) | Component::RootDir => {
                return Err("absolute paths not allowed".into())
            }
            _ => {}
        }
    }

    let abs = root.join(&rel);

    let root_canon = root.canonicalize().map_err(|e| e.to_string())?;
    if abs.exists() {
        let abs_canon = abs.canonicalize().map_err(|e| e.to_string())?;
        if !abs_canon.starts_with(&root_canon) {
            return Err("path escapes root".into());
        }
    } else {
        if let Some(parent) = abs.parent() {
            if parent.exists() {
                let parent_canon = parent.canonicalize().map_err(|e| e.to_string())?;
                if !parent_canon.starts_with(&root_canon) {
                    return Err("path escapes root".into());
                }
            }
        }
    }

    Ok(abs)
}

pub fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_path)?;
        } else {
            std::fs::copy(entry.path(), &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Recursively sum a directory: `(total_bytes, file_count)`.
///
/// Walks with an explicit stack (no recursion depth risk), skips the internal
/// `.bh_filesync` folder, and stops after `max_entries` filesystem entries so
/// a huge tree can't stall `ls`. `size` of a directory entry itself is ignored;
/// only file contents count. On error the partial totals are returned.
pub fn dir_size(path: &Path, max_entries: usize) -> (u64, u64) {
    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut seen: usize = 0;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            seen += 1;
            if seen > max_entries {
                log::warn!(
                    "dir_size truncated: path={:?} cap={} bytes_so_far={} files_so_far={}",
                    path,
                    max_entries,
                    total_bytes,
                    file_count
                );
                return (total_bytes, file_count);
            }
            if entry.file_name().to_string_lossy() == ".bh_filesync" {
                continue;
            }
            let p = entry.path();
            // Fast path: use dir-entry metadata when it already tells us the type.
            let is_dir = entry
                .file_type()
                .map(|t| t.is_dir())
                .unwrap_or_else(|_| p.is_dir());
            if is_dir {
                stack.push(p);
            } else {
                file_count += 1;
                // Metadata len is cheaper than opening the file; fall back to 0
                // when it cannot be read.
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                total_bytes = total_bytes.saturating_add(len);
            }
        }
    }
    (total_bytes, file_count)
}

/// Extensions where deflate barely shrinks anything (already compressed
/// containers, images, audio/video). Stored (no compression) is much cheaper
/// in CPU while producing almost the same size.
fn is_already_compressed(name: &str) -> bool {
    matches!(
        Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "zip" | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "7z"
            | "rar"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "avif"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "mp3"
            | "ogg"
            | "oga"
            | "flac"
            | "aac"
            | "m4a"
            | "opus"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
    )
}

fn zip_options_for(name: &str) -> zip::write::SimpleFileOptions {
    let base = zip::write::SimpleFileOptions::default();
    if is_already_compressed(name) {
        base.compression_method(zip::CompressionMethod::Stored)
    } else {
        base.compression_method(zip::CompressionMethod::Deflated)
    }
}

pub fn search_dir(base: &Path, cur: &Path, query: &str, max: usize, results: &mut Vec<Value>) {
    if results.len() >= max {
        return;
    }
    // Pre-reserve for the caller's `max` budget so recursive pushes don't reallocate.
    results.reserve(max.saturating_sub(results.len()));
    let Ok(rd) = std::fs::read_dir(cur) else {
        return;
    };
    for entry in rd.flatten() {
        if results.len() >= max {
            return;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        // Never expose the internal .bh_filesync folder
        if name == ".bh_filesync" {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);

        if name.to_lowercase().contains(query) {
            // Compat contract: `size` is the recursive total for dirs (see
            // handle_ls), plus explicit `total_size`/`file_count` fields.
            // A tight cap keeps search fast even with many dir hits.
            let (size, total_size, file_count) = if is_dir {
                let (bytes, count) = dir_size(&path, 5_000);
                (bytes, bytes, count)
            } else {
                let s = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                (s, s, 1)
            };
            let mtime = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            results.push(json!({
                "name":       name,
                "path":       rel,
                "is_dir":     is_dir,
                "size":       size,
                "total_size": total_size,
                "file_count": file_count,
                "mtime":      mtime,
                "ext":        extension(&name),
            }));
        }

        if is_dir && path.is_dir() {
            search_dir(base, &path, query, max, results);
        }
    }
}

pub fn zip_directory(abs: &Path, _rel: &str) -> HttpResponse {
    use std::io::Cursor;

    let start = Instant::now();
    log::info!("zip_directory start path={:?}", abs);

    // Pre-scan so we can reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    let (total_bytes, file_count) = dir_size(abs, DIR_SIZE_MAX_ENTRIES);
    log::info!(
        "zip_directory scan path={:?} files={} uncompressed_bytes={}",
        abs,
        file_count,
        total_bytes
    );
    if file_count as usize > MAX_ZIP_FILE_COUNT {
        log::warn!(
            "zip_directory rejected path={:?} files={} over limit {}",
            abs,
            file_count,
            MAX_ZIP_FILE_COUNT
        );
        return HttpResponse::bad_request(format!(
            "too many files in folder ({file_count} > {MAX_ZIP_FILE_COUNT} max)"
        ));
    }
    if total_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
        log::warn!(
            "zip_directory rejected path={:?} bytes={} over limit {}",
            abs,
            total_bytes,
            MAX_ZIP_UNCOMPRESSED_BYTES
        );
        return HttpResponse::bad_request(format!(
            "folder too large to zip ({} > {} limit)",
            total_bytes,
            MAX_ZIP_UNCOMPRESSED_BYTES
        ));
    }

    let mut buf = Cursor::new(Vec::new());
    let mut files_zipped: u64 = 0;
    let mut bytes_in: u64 = 0;
    let build: Result<(), String> = (|| {
        let mut zip = zip::ZipWriter::new(&mut buf);

        fn add_dir(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            base: &Path,
            cur: &Path,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let rd = std::fs::read_dir(cur).map_err(|e| {
                let msg = format!("read_dir {}: {e}", cur.display());
                log::error!("zip_directory {msg}");
                msg
            })?;
            for entry in rd.flatten() {
                // Never bundle the internal sync folder.
                if entry.file_name().to_string_lossy() == ".bh_filesync" {
                    continue;
                }
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap_or(&path);
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if path.is_dir() {
                    let opts = zip_options_for(&rel_str);
                    zip.add_directory(format!("{rel_str}/"), opts)
                        .map_err(|e| {
                            let msg =
                                format!("add_directory {rel_str}: {e}");
                            log::error!("zip_directory {msg}");
                            msg
                        })?;
                    add_dir(zip, base, &path, files_zipped, bytes_in)?;
                } else {
                    // Stream from disk instead of read()-ing the whole file
                    // into RAM, so large folders don't OOM the server.
                    let mut f = std::fs::File::open(&path).map_err(|e| {
                        let msg = format!("open {}: {e}", path.display());
                        log::warn!("zip_directory skip {msg}");
                        msg
                    })?;
                    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                    let opts = zip_options_for(&rel_str);
                    zip.start_file(&rel_str, opts).map_err(|e| {
                        let msg = format!("start_file {rel_str}: {e}");
                        log::error!("zip_directory {msg}");
                        msg
                    })?;
                    std::io::copy(&mut f, zip).map_err(|e| {
                        let msg = format!("copy {rel_str}: {e}");
                        log::error!("zip_directory {msg}");
                        msg
                    })?;
                    *files_zipped += 1;
                    *bytes_in = bytes_in.saturating_add(len);
                }
            }
            Ok(())
        }

        add_dir(&mut zip, abs, abs, &mut files_zipped, &mut bytes_in)?;
        zip.finish().map_err(|e| {
            let msg = format!("zip finish: {e}");
            log::error!("zip_directory {msg} path={:?}", abs);
            msg
        })?;
        Ok(())
    })();

    if let Err(e) = build {
        log::error!(
            "zip_directory failed path={:?} files_so_far={} elapsed_ms={} error={}",
            abs,
            files_zipped,
            start.elapsed().as_millis(),
            e
        );
        return HttpResponse::internal_error(format!("zip failed: {e}"));
    }

    let out = buf.into_inner();
    log::info!(
        "zip_directory done path={:?} files={} bytes_in={} bytes_out={} elapsed_ms={}",
        abs,
        files_zipped,
        bytes_in,
        out.len(),
        start.elapsed().as_millis()
    );

    let name = abs
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());

    HttpResponse {
        status: 200,
        content_type: "application/zip".into(),
        headers: {
            let mut h = HashMap::with_capacity(1);
            h.insert(
                "content-disposition".into(),
                format!("attachment; filename=\"{name}.zip\""),
            );
            h
        },
        body: out,
    }
}

/// Zip several root-relative paths into one archive.
///
/// Each entry keeps its relative path as the name inside the zip, so two
/// files with the same base name in different folders do not collide.
/// Directories are added recursively under their own relative path.
/// The internal `.bh_filesync` folder is always skipped.
///
/// Returns `Err(message)` when the selection is empty, too large, or any
/// entry is missing — callers map this to a 400 response. I/O failures while
/// streaming the zip itself are returned as `Ok(500)` so they are not
/// mistaken for a bad selection.
pub fn zip_paths(root: &Path, rels: &[String]) -> Result<HttpResponse, String> {
    use std::io::Cursor;

    if rels.is_empty() {
        return Err("no paths selected".into());
    }
    if rels.len() > 500 {
        return Err("too many paths selected (max 500)".into());
    }

    let mut resolved: Vec<(PathBuf, String)> = Vec::with_capacity(rels.len());
    for rel in rels {
        let abs = resolve(root, rel)?;
        if !abs.exists() {
            return Err(format!("not found: {rel}"));
        }
        if rel == ".bh_filesync" || rel.starts_with(".bh_filesync/") {
            return Err("cannot download the internal sync folder".into());
        }
        resolved.push((abs, rel.clone()));
    }

    let mut buf = Cursor::new(Vec::new());
    let start = Instant::now();
    log::info!("zip_paths start count={} paths={:?}", resolved.len(), rels);

    // Pre-scan estimate: reject absurd selections with a clear 400 instead of
    // buffering gigabytes and tripping a reverse-proxy timeout (504).
    {
        let mut est_bytes: u64 = 0;
        let mut est_files: u64 = 0;
        for (abs, rel) in &resolved {
            if abs.is_dir() {
                let (b, c) = dir_size(abs, DIR_SIZE_MAX_ENTRIES);
                est_bytes = est_bytes.saturating_add(b);
                est_files = est_files.saturating_add(c);
                // Empty dirs contribute nothing; count the dir marker itself
                // so the guard can't be bypassed with thousands of empties.
                if c == 0 {
                    est_files += 1;
                }
            } else {
                est_files += 1;
                est_bytes =
                    est_bytes.saturating_add(abs.metadata().map(|m| m.len()).unwrap_or(0));
            }
            if est_files as usize > MAX_ZIP_FILE_COUNT
                || est_bytes > MAX_ZIP_UNCOMPRESSED_BYTES
            {
                break;
            }
            let _ = rel;
        }
        log::info!(
            "zip_paths scan count={} est_files={} est_bytes={}",
            resolved.len(),
            est_files,
            est_bytes
        );
        if est_files as usize > MAX_ZIP_FILE_COUNT {
            log::warn!(
                "zip_paths rejected count={} est_files={} over limit {}",
                resolved.len(),
                est_files,
                MAX_ZIP_FILE_COUNT
            );
            return Err(format!(
                "too many files selected ({est_files} > {MAX_ZIP_FILE_COUNT} max)"
            ));
        }
        if est_bytes > MAX_ZIP_UNCOMPRESSED_BYTES {
            log::warn!(
                "zip_paths rejected count={} est_bytes={} over limit {}",
                resolved.len(),
                est_bytes,
                MAX_ZIP_UNCOMPRESSED_BYTES
            );
            return Err(format!(
                "selection too large to zip ({est_bytes} bytes > {MAX_ZIP_UNCOMPRESSED_BYTES} limit)"
            ));
        }
    }

    let mut files_zipped: u64 = 0;
    let mut bytes_in: u64 = 0;
    let build: Result<(), String> = (|| {
        let mut zip = zip::ZipWriter::new(&mut buf);

        fn add_file(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            abs: &Path,
            arcname: &str,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            // Stream from disk instead of read()-ing the whole file into RAM.
            let mut f = std::fs::File::open(abs).map_err(|e| {
                let msg = format!("open {}: {e}", abs.display());
                log::warn!("zip_paths skip {msg}");
                msg
            })?;
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let opts = zip_options_for(arcname);
            zip.start_file(arcname, opts).map_err(|e| {
                let msg = format!("start_file {arcname}: {e}");
                log::error!("zip_paths {msg}");
                msg
            })?;
            std::io::copy(&mut f, zip).map_err(|e| {
                let msg = format!("copy {arcname}: {e}");
                log::error!("zip_paths {msg}");
                msg
            })?;
            *files_zipped += 1;
            *bytes_in = bytes_in.saturating_add(len);
            Ok(())
        }

        fn add_dir_recursive(
            zip: &mut zip::ZipWriter<&mut Cursor<Vec<u8>>>,
            abs_dir: &Path,
            prefix: &str,
            files_zipped: &mut u64,
            bytes_in: &mut u64,
        ) -> Result<(), String> {
            let rd = std::fs::read_dir(abs_dir).map_err(|e| {
                let msg = format!("read_dir {}: {e}", abs_dir.display());
                log::error!("zip_paths {msg}");
                msg
            })?;
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == ".bh_filesync" {
                    continue;
                }
                let path = entry.path();
                let arcname = format!("{prefix}/{name}");
                if path.is_dir() {
                    let opts = zip_options_for(&arcname);
                    zip.add_directory(format!("{arcname}/"), opts)
                        .map_err(|e| {
                            let msg = format!("add_directory {arcname}: {e}");
                            log::error!("zip_paths {msg}");
                            msg
                        })?;
                    add_dir_recursive(&mut *zip, &path, &arcname, files_zipped, bytes_in)?;
                } else {
                    add_file(&mut *zip, &path, &arcname, files_zipped, bytes_in)?;
                }
            }
            Ok(())
        }

        for (abs, rel) in &resolved {
            let arcname = rel.replace('\\', "/");
            if abs.is_dir() {
                let opts = zip_options_for(&arcname);
                zip.add_directory(format!("{arcname}/"), opts)
                    .map_err(|e| {
                        let msg = format!("add_directory {arcname}: {e}");
                        log::error!("zip_paths {msg}");
                        msg
                    })?;
                add_dir_recursive(&mut zip, abs, &arcname, &mut files_zipped, &mut bytes_in)?;
            } else {
                add_file(&mut zip, abs, &arcname, &mut files_zipped, &mut bytes_in)?;
            }
        }
        zip.finish().map_err(|e| {
            let msg = format!("zip finish: {e}");
            log::error!("zip_paths {msg}");
            msg
        })?;
        Ok(())
    })();

    if let Err(e) = build {
        log::error!(
            "zip_paths failed count={} files_so_far={} elapsed_ms={} error={}",
            resolved.len(),
            files_zipped,
            start.elapsed().as_millis(),
            e
        );
        // open/read failures for individual entries are client-visible (400),
        // zip-stream failures already logged above; surface as 500 via caller.
        // zip_paths returns Err -> caller maps to 400, so only return Err for
        // selection problems; stream failures become Ok(500) here.
        return Ok(HttpResponse::internal_error(format!("zip failed: {e}")));
    }

    let out = buf.into_inner();
    log::info!(
        "zip_paths done count={} files={} bytes_in={} bytes_out={} elapsed_ms={}",
        resolved.len(),
        files_zipped,
        bytes_in,
        out.len(),
        start.elapsed().as_millis()
    );

    Ok(HttpResponse {
        status: 200,
        content_type: "application/zip".into(),
        headers: {
            let mut h = HashMap::with_capacity(1);
            h.insert(
                "content-disposition".into(),
                "attachment; filename=\"multi-download.zip\"".to_string(),
            );
            h
        },
        body: out,
    })
}

pub fn extension(name: &str) -> &str {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
}

pub fn mime_for_file(path: &str) -> &'static str {
    match Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "tiff" | "tif" => "image/tiff",
        "avif" => "image/avif",

        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "ogv" => "video/ogg",

        "mp3" => "audio/mpeg",
        "ogg" | "oga" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "m4a" => "audio/mp4",
        "opus" => "audio/opus",

        "txt" | "md" | "rst" | "ini" | "cfg" | "conf" | "env" | "gitignore" | "log" | "csv" => {
            "text/plain; charset=utf-8"
        }
        "html" | "htm" => "text/html; charset=utf-8",
        "css" | "scss" | "sass" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" | "jsx" => "application/javascript; charset=utf-8",
        "ts" | "tsx" | "mts" => "application/typescript; charset=utf-8",
        "json" | "jsonc" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "yml" | "yaml" => "text/yaml; charset=utf-8",
        "toml" => "application/toml; charset=utf-8",
        "rs" | "py" | "go" | "java" | "c" | "cpp" | "h" | "hpp" | "cs" | "rb" | "php" | "sh"
        | "bash" | "zsh" | "sql" | "kt" | "swift" | "lua" | "r" | "pl" | "ex" | "exs" | "hs"
        | "scala" | "proto" | "graphql" | "gql" | "tf" | "hcl" | "nix" | "vue" | "svelte" => {
            "text/plain; charset=utf-8"
        }

        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "bz2" => "application/x-bzip2",
        "xz" => "application/x-xz",
        "7z" => "application/x-7z-compressed",
        "rar" => "application/x-rar-compressed",

        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}
