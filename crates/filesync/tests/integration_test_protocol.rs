use std::io::{self, Cursor, Write};
use std::path::PathBuf;

use bytehive_filesync::protocol::{
    read_message, serialise_message, write_frame, write_message, FileBundle, FileData,
    FileMetadata, Manifest, Message, BUNDLE_MAX_BYTES, BUNDLE_MAX_FILES, FILE_CHUNK_SIZE,
    LARGE_FILE_THRESHOLD, MAX_DECOMPRESSED_BYTES, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};

fn frame_with_body(body: &[u8]) -> Vec<u8> {
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

fn hello_msg() -> Message {
    Message::Hello {
        node_id: "test-node".to_string(),
        protocol_version: PROTOCOL_VERSION,
        credential: Some("s3cr3t".to_string()),
    }
}

fn bundle_msg(filename: &str, content: &[u8]) -> Message {
    let hash: [u8; 32] = blake3::hash(content).into();
    Message::Bundle(FileBundle {
        files: vec![FileData {
            metadata: FileMetadata {
                rel_path: PathBuf::from(filename),
                size: content.len() as u64,
                hash,
                modified_ms: 1_000_000,
                change_sequence: 0,
                is_dir: false,
            },
            content: content.to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 42,
    })
}

#[test]
fn roundtrip_hello() {
    let msg = hello_msg();
    let frame = serialise_message(&msg).unwrap();
    assert!(
        frame.len() >= 4,
        "frame must have at least the 4-byte length prefix"
    );
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::Hello {
            node_id,
            protocol_version,
            credential,
        } => {
            assert_eq!(node_id, "test-node");
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            assert_eq!(credential, Some("s3cr3t".to_string()));
        }
        _ => panic!("expected Hello"),
    }
}

#[test]
fn roundtrip_bundle() {
    let content = b"the quick brown fox";
    let msg = bundle_msg("fox.txt", content);
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::Bundle(b) => {
            assert_eq!(b.bundle_id, 42);
            assert_eq!(b.files.len(), 1);
            assert_eq!(b.files[0].content, content);
            assert_eq!(b.files[0].metadata.size, content.len() as u64);
            let expected: [u8; 32] = blake3::hash(content).into();
            assert_eq!(b.files[0].metadata.hash, expected);
        }
        _ => panic!("expected Bundle"),
    }
}

#[test]
fn roundtrip_delete() {
    let msg = Message::Delete {
        paths: vec![PathBuf::from("a.txt"), PathBuf::from("sub/b.txt")],
        deleted_at_ms: 1_700_000_000_000,
        deleter: "test-node".to_string(),
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::Delete {
            paths,
            deleted_at_ms,
            deleter,
        } => {
            assert_eq!(paths.len(), 2);
            assert_eq!(paths[0], PathBuf::from("a.txt"));
            assert_eq!(paths[1], PathBuf::from("sub/b.txt"));
            assert_eq!(deleted_at_ms, 1_700_000_000_000);
            assert_eq!(deleter, "test-node");
        }
        _ => panic!("expected Delete"),
    }
}

#[test]
fn roundtrip_sync_complete() {
    let msg = Message::SyncComplete;
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::SyncComplete => {}
        _ => panic!("expected SyncComplete"),
    }
}

#[test]
fn roundtrip_manifest_exchange() {
    let mut files = std::collections::HashMap::new();
    let path = PathBuf::from("readme.md");
    let hash = [0xABu8; 32];
    files.insert(
        path.clone(),
        FileMetadata {
            rel_path: path,
            size: 42,
            hash,
            modified_ms: 9999,
            change_sequence: 0,
            is_dir: false,
        },
    );
    let manifest = Manifest {
        files,
        node_id: "node-abc".to_string(),
    };
    let msg = Message::ManifestExchange(manifest);
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::ManifestExchange(m) => {
            assert_eq!(m.node_id, "node-abc");
            assert_eq!(m.files.len(), 1);
            let meta = m.files.get(&PathBuf::from("readme.md")).unwrap();
            assert_eq!(meta.size, 42);
            assert_eq!(meta.hash, [0xABu8; 32]);
        }
        _ => panic!("expected ManifestExchange"),
    }
}

#[test]
fn roundtrip_large_file_start() {
    let hash = [0xCDu8; 32];
    let metadata = FileMetadata {
        rel_path: PathBuf::from("big.bin"),
        size: 32 * 1024 * 1024,
        hash,
        modified_ms: 12345,
        change_sequence: 0,
        is_dir: false,
    };
    let msg = Message::LargeFileStart {
        metadata,
        total_chunks: 4,
        action_ms: Some(777),

        base_hash: None,
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::LargeFileStart {
            metadata: m,
            total_chunks,
            action_ms,

            base_hash: None,
        } => {
            assert_eq!(action_ms, Some(777));
            assert_eq!(total_chunks, 4);
            assert_eq!(m.size, 32 * 1024 * 1024);
            assert_eq!(m.hash, [0xCDu8; 32]);
            assert_eq!(m.rel_path, PathBuf::from("big.bin"));
        }
        _ => panic!("expected LargeFileStart"),
    }
}

#[test]
fn roundtrip_large_file_chunk() {
    let data = vec![42u8; 1024];
    let msg = Message::LargeFileChunk {
        path: PathBuf::from("big.bin"),
        chunk_index: 3,
        data: data.clone(),
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::LargeFileChunk {
            path,
            chunk_index,
            data: d,
        } => {
            assert_eq!(path, PathBuf::from("big.bin"));
            assert_eq!(chunk_index, 3);
            assert_eq!(d, data);
        }
        _ => panic!("expected LargeFileChunk"),
    }
}

#[test]
fn roundtrip_large_file_end() {
    let hash = [0xEFu8; 32];
    let msg = Message::LargeFileEnd {
        path: PathBuf::from("big.bin"),
        final_hash: hash,
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::LargeFileEnd { path, final_hash } => {
            assert_eq!(path, PathBuf::from("big.bin"));
            assert_eq!(final_hash, hash);
        }
        _ => panic!("expected LargeFileEnd"),
    }
}

#[test]
fn write_read_message_roundtrip() {
    let msg = hello_msg();
    let mut buf = Vec::new();
    write_message(&mut buf, &msg).unwrap();
    let mut cur = Cursor::new(buf);
    match read_message(&mut cur).unwrap() {
        Message::Hello { node_id, .. } => assert_eq!(node_id, "test-node"),
        _ => panic!("expected Hello"),
    }
}

#[test]
fn read_message_rejects_oversized_frame() {
    let bad_len = (MAX_FRAME_BYTES as u32).saturating_add(1);
    let buf = bad_len.to_be_bytes().to_vec();
    let mut cur = Cursor::new(buf);
    let err = read_message(&mut cur).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("MAX_FRAME_BYTES") || err.to_string().contains("exceeds"));
}

#[test]
fn serialise_message_produces_valid_length_prefix() {
    let msg = bundle_msg("tiny.txt", b"x");
    let frame = serialise_message(&msg).unwrap();
    let declared = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(declared, frame.len() - 4);
}

#[test]
fn constants_are_consistent() {
    assert!(LARGE_FILE_THRESHOLD > 0);
    assert!(BUNDLE_MAX_BYTES > 0);
    assert!(BUNDLE_MAX_FILES > 0);
    assert!(FILE_CHUNK_SIZE > 0);
    assert!(MAX_FRAME_BYTES >= BUNDLE_MAX_BYTES);
    assert!(MAX_FRAME_BYTES >= FILE_CHUNK_SIZE);
    assert!(MAX_DECOMPRESSED_BYTES >= BUNDLE_MAX_BYTES);
    assert!(MAX_DECOMPRESSED_BYTES >= FILE_CHUNK_SIZE);
    assert!(PROTOCOL_VERSION >= 1);
}

#[test]
fn roundtrip_rename() {
    let msg = Message::Rename {
        from: PathBuf::from("old/path.txt"),
        to: PathBuf::from("new/path.txt"),
        action_ms: 4242,
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::Rename { from, to, action_ms } => {
            assert_eq!(from, PathBuf::from("old/path.txt"));
            assert_eq!(to, PathBuf::from("new/path.txt"));
            assert_eq!(action_ms, 4242);
        }
        _ => panic!("expected Rename"),
    }
}

#[test]
fn roundtrip_request_chunks() {
    let msg = Message::RequestChunks {
        path: PathBuf::from("big.bin"),
        chunk_indices: vec![0, 2, 5],
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::RequestChunks {
            path,
            chunk_indices,
        } => {
            assert_eq!(path, PathBuf::from("big.bin"));
            assert_eq!(chunk_indices, vec![0, 2, 5]);
        }
        _ => panic!("expected RequestChunks"),
    }
}

#[test]
fn truncated_header_returns_error() {
    let short = vec![0u8, 0]; // only 2 bytes instead of 4
    let mut cur = Cursor::new(short);
    let err = read_message(&mut cur).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn truncated_body_returns_error() {
    let declared_len: u32 = 100;
    let mut frame = declared_len.to_be_bytes().to_vec();
    frame.extend_from_slice(&[0u8; 10]); // only 10 bytes instead of 100
    let mut cur = Cursor::new(frame);
    let err = read_message(&mut cur).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn roundtrip_hello_no_credential() {
    let msg = Message::Hello {
        node_id: "anon-node".to_string(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    };
    let frame = serialise_message(&msg).unwrap();
    let mut cur = Cursor::new(frame);
    match read_message(&mut cur).unwrap() {
        Message::Hello {
            node_id,
            credential,
            ..
        } => {
            assert_eq!(node_id, "anon-node");
            assert_eq!(credential, None);
        }
        _ => panic!("expected Hello"),
    }
}

#[test]
fn delete_message_length_prefix_is_consistent() {
    let msg1 = Message::Delete {
        paths: vec![PathBuf::from("a.txt")],
        deleted_at_ms: 1,
        deleter: String::new(),
    };
    let msg2 = Message::Delete {
        paths: vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")],
        deleted_at_ms: 1,
        deleter: String::new(),
    };
    let frame1 = serialise_message(&msg1).unwrap();
    let frame2 = serialise_message(&msg2).unwrap();
    let len1 = u32::from_be_bytes(frame1[..4].try_into().unwrap()) as usize;
    let len2 = u32::from_be_bytes(frame2[..4].try_into().unwrap()) as usize;
    assert_eq!(len1, frame1.len() - 4);
    assert_eq!(len2, frame2.len() - 4);
    assert!(
        frame2.len() > frame1.len(),
        "more paths must produce a larger frame"
    );
}

#[test]
fn read_message_rejects_malformed_lz4_body() {
    // Too short for the 4-byte LZ4 size prefix.
    let frame = frame_with_body(&[0x01, 0x02]);
    let err = read_message(&mut Cursor::new(frame)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Declared uncompressed size 16 with an invalid literal-length payload.
    let frame = frame_with_body(&[0x10, 0x00, 0x00, 0x00, 0xff, 0xff]);
    let err = read_message(&mut Cursor::new(frame)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn read_message_rejects_malformed_bincode_payload() {
    // Valid LZ4 wrapping bytes that are not a valid bincode `Message`.
    let body = lz4_flex::compress_prepend_size(&[0xff, 0xff, 0xff, 0xff]);
    let frame = frame_with_body(&body);
    let err = read_message(&mut Cursor::new(frame)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn read_message_rejects_oversized_decompressed_size_without_allocating() {
    for declared in [MAX_DECOMPRESSED_BYTES + 1, u32::MAX as usize] {
        // A tiny compressed body whose LZ4 header claims a huge decompressed
        // size. Must be rejected from the size prefix alone.
        let mut body = (declared as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0u8; 8]);
        let frame = frame_with_body(&body);
        let err = read_message(&mut Cursor::new(frame)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("MAX_DECOMPRESSED_BYTES"),
            "unexpected error for declared size {declared}: {err}"
        );
    }
}

#[test]
fn roundtrip_payload_larger_than_legacy_decompressed_cap() {
    // A large compressible bundle: bincode payload exceeds 32 MiB but the
    // compressed wire frame stays small. Large manifests expand similarly when
    // decompressed, so MAX_DECOMPRESSED_BYTES must exceed MAX_FRAME_BYTES.
    let content = vec![b'a'; 40 * 1024 * 1024];
    let msg = bundle_msg("large.txt", &content);
    let frame = serialise_message(&msg).unwrap();
    assert!(
        frame.len() < 1024 * 1024,
        "compressible payload should stay small on the wire: {}",
        frame.len()
    );
    match read_message(&mut Cursor::new(frame)).unwrap() {
        Message::Bundle(b) => {
            assert_eq!(b.files[0].content.len(), content.len());
        }
        other => panic!("expected Bundle, got {other:?}"),
    }
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated write failure",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated flush failure",
        ))
    }
}

struct FlushFailWriter {
    written: usize,
}

impl Write for FlushFailWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "simulated flush failure",
        ))
    }
}

#[test]
fn write_frame_and_write_message_propagate_writer_errors() {
    let mut w = FailingWriter;
    let err = write_frame(&mut w, &[1, 2, 3]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    let mut w = FailingWriter;
    let err = write_message(&mut w, &Message::Ping).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

    let mut w = FlushFailWriter { written: 0 };
    let err = write_frame(&mut w, &[1, 2, 3]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(w.written, 3);
}
