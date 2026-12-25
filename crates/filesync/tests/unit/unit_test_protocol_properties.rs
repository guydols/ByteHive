use super::*;
use bytehive_core::shares::Role;
use proptest::array::uniform32;
use proptest::prelude::*;
use std::io::Cursor;
use std::path::PathBuf;

const SAFE_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

fn safe_char() -> impl Strategy<Value = char> {
    (0usize..SAFE_CHARS.len()).prop_map(|i| SAFE_CHARS[i] as char)
}

fn safe_word() -> impl Strategy<Value = String> {
    prop::collection::vec(safe_char(), 1..=12).prop_map(|cs| cs.into_iter().collect())
}

fn path_strategy() -> impl Strategy<Value = PathBuf> {
    prop::collection::vec(safe_word(), 1..=3)
        .prop_map(|parts| PathBuf::from(parts.join("/")))
}

fn action_stamp() -> impl Strategy<Value = Option<u64>> {
    // Equal weight for live-action (Some) and catch-up (None) transfers.
    prop_oneof![Just(None), any::<u64>().prop_map(Some)]
}

fn role() -> impl Strategy<Value = Role> {
    prop_oneof![Just(Role::None), Just(Role::Viewer), Just(Role::Editor)]
}

fn regions() -> impl Strategy<Value = Vec<(String, Role)>> {
    prop::collection::vec(
        (
            prop::collection::vec(safe_char(), 0..=8)
                .prop_map(|cs| cs.into_iter().collect::<String>()),
            role(),
        ),
        0..=3,
    )
}

fn reject_code() -> impl Strategy<Value = RejectCode> {
    prop_oneof![
        Just(RejectCode::Forbidden),
        Just(RejectCode::Unknown),
        Just(RejectCode::Offline),
        Just(RejectCode::VersionMismatch),
        Just(RejectCode::Other),
        Just(RejectCode::ResyncRequired),
    ]
}

fn file_metadata() -> impl Strategy<Value = FileMetadata> {
    (
        path_strategy(),
        0u64..=1_000_000,
        uniform32(any::<u8>()),
        any::<u64>(),
        any::<u64>(),
        any::<bool>(),
    )
        .prop_map(
            |(rel_path, size, hash, modified_ms, change_sequence, is_dir)| FileMetadata {
                rel_path,
                size,
                hash,
                modified_ms,
                change_sequence,
                is_dir,
            },
        )
}

fn base_hash_strategy() -> impl Strategy<Value = Option<[u8; 32]>> {
    prop::option::of(uniform32(any::<u8>()))
}

fn file_data() -> impl Strategy<Value = FileData> {
    (
        file_metadata(),
        prop::collection::vec(any::<u8>(), 0..=32),
        action_stamp(),
        base_hash_strategy(),
    )
        .prop_map(|(metadata, content, action_ms, base_hash)| FileData {
            metadata,
            content,
            action_ms,
            base_hash,
        })
}

fn file_bundle() -> impl Strategy<Value = FileBundle> {
    (
        prop::collection::vec(file_data(), 0..=3),
        any::<u64>(),
    )
        .prop_map(|(files, bundle_id)| FileBundle { files, bundle_id })
}

fn manifest() -> impl Strategy<Value = Manifest> {
    // Keep the map to at most one entry: bincode serialises HashMap entries in
    // iteration order, which is not preserved across deserialisation, so
    // multi-entry maps would not round-trip to identical bytes.
    (
        prop::collection::hash_map(path_strategy(), file_metadata(), 0..=1),
        safe_word(),
    )
        .prop_map(|(files, node_id)| Manifest { files, node_id })
}

fn tombstone() -> impl Strategy<Value = TombstoneDto> {
    (
        path_strategy(),
        any::<u64>(),
        safe_word(),
        prop::option::of(safe_word()),
        prop::option::of(any::<u64>()),
        any::<bool>(),
    )
        .prop_map(
            |(path, deleted_at_ms, deleter_node, prev_hash, prev_mtime_ms, alive)| TombstoneDto {
                path,
                deleted_at_ms,
                deleter_node,
                prev_hash,
                prev_mtime_ms,
                alive,
            },
        )
}

fn share_list_item() -> impl Strategy<Value = ShareListItem> {
    (safe_word(), safe_word(), role()).prop_map(|(id, name, role)| ShareListItem { id, name, role })
}

fn message_strategy() -> impl Strategy<Value = Message> {
    prop_oneof![
        (safe_word(), any::<u32>(), prop::option::of(safe_word())).prop_map(
            |(node_id, protocol_version, credential)| Message::Hello {
                node_id,
                protocol_version,
                credential,
            }
        ),
        safe_word().prop_map(|fingerprint| Message::ApprovalPending { fingerprint }),
        (reject_code(), safe_word())
            .prop_map(|(code, reason)| Message::Rejected { code, reason }),
        manifest().prop_map(Message::ManifestExchange),
        file_bundle().prop_map(Message::Bundle),
        (any::<u64>(), prop::collection::vec(any::<u64>(), 0..=4)).prop_map(
            |(bundle_id, sequence_numbers)| Message::ChangeAcknowledgment {
                bundle_id,
                sequence_numbers,
            }
        ),
        (
            prop::collection::vec(path_strategy(), 0..=3),
            any::<u64>(),
            safe_word(),
        )
            .prop_map(|(paths, deleted_at_ms, deleter)| Message::Delete {
                paths,
                deleted_at_ms,
                deleter,
            }),
        prop::collection::vec(tombstone(), 0..=3)
            .prop_map(|entries| Message::LedgerExchange { entries }),
        (0usize..=1_000_000).prop_map(|received| Message::LedgerAck { received }),
        Just(Message::SyncComplete),
        (file_metadata(), any::<u32>(), action_stamp(), base_hash_strategy()).prop_map(
            |(metadata, total_chunks, action_ms, base_hash)| Message::LargeFileStart {
                metadata,
                total_chunks,
                action_ms,
                base_hash,
            }
        ),
        (
            path_strategy(),
            any::<u32>(),
            prop::collection::vec(any::<u8>(), 0..=32),
        )
            .prop_map(|(path, chunk_index, data)| Message::LargeFileChunk {
                path,
                chunk_index,
                data,
            }),
        (path_strategy(), uniform32(any::<u8>()))
            .prop_map(|(path, final_hash)| Message::LargeFileEnd { path, final_hash }),
        (
            path_strategy(),
            prop::collection::vec(any::<u32>(), 0..=4),
        )
            .prop_map(|(path, chunk_indices)| Message::RequestChunks {
                path,
                chunk_indices,
            }),
        (path_strategy(), path_strategy(), any::<u64>()).prop_map(
            |(from, to, action_ms)| Message::Rename {
                from,
                to,
                action_ms,
            }
        ),
        (any::<u64>(), any::<u64>()).prop_map(|(available_bytes, required_bytes)| {
            Message::InsufficientDiskSpace {
                available_bytes,
                required_bytes,
            }
        }),
        Just(Message::Ping),
        Just(Message::Pong),
        any::<u64>().prop_map(|upto_seq| Message::ActionBatchEnd { upto_seq }),
        any::<u64>().prop_map(|upto_seq| Message::ActionBatchAck { upto_seq }),
        (safe_word(), prop::option::of(safe_word())).prop_map(|(share_name, share_id)| {
            Message::ShareBind {
                share_name,
                share_id,
            }
        }),
        (safe_word(), regions())
            .prop_map(|(share_id, regions)| Message::ShareBound { share_id, regions }),
        regions().prop_map(|regions| Message::AccessChanged { regions }),
        safe_word().prop_map(|reason| Message::AccessRevoked { reason }),
        (safe_word(), prop::collection::vec(path_strategy(), 0..=3))
            .prop_map(|(reason, paths)| Message::PermissionDenied { reason, paths }),
        Just(Message::ShareListRequest),
        prop::collection::vec(share_list_item(), 0..=3)
            .prop_map(|shares| Message::ShareList { shares }),
        (safe_word(), any::<u64>(), prop::collection::vec(path_strategy(), 0..=3)).prop_map(
            |(client_ref, count, sample)| Message::TripwireReport {
                client_ref,
                count,
                sample,
            }
        ),
        (safe_word(), any::<u64>())
            .prop_map(|(hold_id, count)| Message::TripwireHold { hold_id, count }),
        (
            safe_word(),
            any::<bool>(),
            prop::collection::vec(path_strategy(), 0..=3),
            any::<bool>(),
        )
            .prop_map(|(hold_id, discard, paths, done)| Message::TripwireResolved {
                hold_id,
                discard,
                paths,
                done,
            }),
        (
            safe_word(),
            prop::option::of(safe_word()),
            any::<u64>(),
            prop::option::of(safe_word()),
        )
            .prop_map(|(client_ref, hold_id, count, reason)| Message::TripwireReportAck {
                client_ref,
                hold_id,
                count,
                reason,
            }),
    ]
}

proptest! {
    #[test]
    fn representative_messages_roundtrip_through_codec(msg in message_strategy()) {
        let frame = serialise_message(&msg);
        prop_assert!(frame.is_ok(), "serialise failed: {:?}", frame.as_ref().err());
        let frame = frame.unwrap();

        let decoded = read_message(&mut Cursor::new(&frame));
        prop_assert!(decoded.is_ok(), "decode failed: {:?}", decoded.as_ref().err());
        let decoded = decoded.unwrap();

        let reserialised = serialise_message(&decoded);
        prop_assert!(reserialised.is_ok(), "re-serialise failed: {:?}", reserialised.as_ref().err());
        let reserialised = reserialised.unwrap();
        prop_assert_eq!(&frame, &reserialised);

        let decoded_again = read_message(&mut Cursor::new(&reserialised));
        prop_assert!(decoded_again.is_ok(), "second decode failed: {:?}", decoded_again.as_ref().err());
        let decoded_again = decoded_again.unwrap();

        let reserialised_again = serialise_message(&decoded_again);
        prop_assert!(reserialised_again.is_ok(), "second re-serialise failed: {:?}", reserialised_again.as_ref().err());
        let reserialised_again = reserialised_again.unwrap();
        prop_assert_eq!(&reserialised, &reserialised_again);
    }
}
