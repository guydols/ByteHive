//! Wire tests for RejectCode, ShareBind/ShareBound, ShareList,
//! Access/Permission variants and tripwire variants roundtrip via bincode+lz4.

use std::io::Cursor;
use std::path::PathBuf;

use bytehive_core::shares::Role;
use bytehive_filesync::protocol::{
    read_message, serialise_message, Message, RejectCode, ShareListItem,
};

fn roundtrip(msg: &Message) -> Message {
    let frame = serialise_message(msg).unwrap();
    read_message(&mut Cursor::new(frame)).unwrap()
}

#[test]
fn rejected_carries_code_and_reason() {
    for code in [
        RejectCode::Forbidden,
        RejectCode::Unknown,
        RejectCode::Offline,
        RejectCode::VersionMismatch,
        RejectCode::Other,
        RejectCode::ResyncRequired,
    ] {
        let msg = Message::Rejected {
            code,
            reason: "why".into(),
        };
        match roundtrip(&msg) {
            Message::Rejected { code: got, reason } => {
                assert_eq!(got, code);
                assert_eq!(reason, "why");
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
    }
}

#[test]
fn share_bind_and_bound_roundtrip() {
    let msg = Message::ShareBind {
        share_name: "Docs".into(),
        share_id: Some("s1".into()),
    };
    assert!(matches!(
        roundtrip(&msg),
        Message::ShareBind { share_name, share_id: Some(id) }
            if share_name == "Docs" && id == "s1"
    ));
    let regions = vec![
        ("sub".to_string(), Role::Viewer),
        (String::new(), Role::Editor),
    ];
    let msg = Message::ShareBound {
        share_id: "s1".into(),
        regions: regions.clone(),
    };
    match roundtrip(&msg) {
        Message::ShareBound { share_id, regions: got } => {
            assert_eq!(share_id, "s1");
            assert_eq!(got, regions);
        }
        other => panic!("expected ShareBound, got {other:?}"),
    }
    let msg = Message::AccessChanged {
        regions: regions.clone(),
    };
    match roundtrip(&msg) {
        Message::AccessChanged { regions: got } => assert_eq!(got, regions),
        other => panic!("expected AccessChanged, got {other:?}"),
    }
    let msg = Message::AccessRevoked {
        reason: "removed".into(),
    };
    assert!(matches!(
        roundtrip(&msg),
        Message::AccessRevoked { reason } if reason == "removed"
    ));
}

#[test]
fn share_list_and_permission_denied_roundtrip() {
    let msg = Message::ShareList {
        shares: vec![
            ShareListItem {
                id: "s1".into(),
                name: "One".into(),
                role: Role::Editor,
            },
            ShareListItem {
                id: "s2".into(),
                name: "Two".into(),
                role: Role::Viewer,
            },
        ],
    };
    match roundtrip(&msg) {
        Message::ShareList { shares } => {
            assert_eq!(shares.len(), 2);
            assert_eq!(shares[0].id, "s1");
            assert_eq!(shares[0].role, Role::Editor);
            assert_eq!(shares[1].role, Role::Viewer);
        }
        other => panic!("expected ShareList, got {other:?}"),
    }
    assert!(matches!(roundtrip(&Message::ShareListRequest), Message::ShareListRequest));
    let msg = Message::PermissionDenied {
        reason: "viewer".into(),
        paths: vec![PathBuf::from("a"), PathBuf::from("b/c")],
    };
    match roundtrip(&msg) {
        Message::PermissionDenied { reason, paths } => {
            assert_eq!(reason, "viewer");
            assert_eq!(paths, vec![PathBuf::from("a"), PathBuf::from("b/c")]);
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
}

#[test]
fn tripwire_variants_roundtrip() {
    let report = Message::TripwireReport {
        client_ref: "cref-1".into(),
        count: 42,
        sample: vec![PathBuf::from("x")],
    };
    assert!(matches!(
        roundtrip(&report),
        Message::TripwireReport { client_ref, count: 42, sample }
            if client_ref == "cref-1" && sample == vec![PathBuf::from("x")]
    ));
    let ack = Message::TripwireReportAck {
        client_ref: "cref-1".into(),
        hold_id: Some("srv-hold-1".into()),
        count: 42,
        reason: None,
    };
    assert!(matches!(
        roundtrip(&ack),
        Message::TripwireReportAck { client_ref, hold_id: Some(hold_id), count: 42, reason: None }
            if client_ref == "cref-1" && hold_id == "srv-hold-1"
    ));
    let rejected = Message::TripwireReportAck {
        client_ref: "cref-2".into(),
        hold_id: None,
        count: 0,
        reason: Some("bad count".into()),
    };
    assert!(matches!(
        roundtrip(&rejected),
        Message::TripwireReportAck { client_ref, hold_id: None, reason: Some(reason), .. }
            if client_ref == "cref-2" && reason == "bad count"
    ));
    let hold = Message::TripwireHold {
        hold_id: "h1".into(),
        count: 42,
    };
    assert!(matches!(
        roundtrip(&hold),
        Message::TripwireHold { hold_id, count: 42 } if hold_id == "h1"
    ));
    let resolved = Message::TripwireResolved {
        hold_id: "h1".into(),
        discard: true,
        paths: vec![PathBuf::from("a"), PathBuf::from("b")],
        done: true,
    };
    match roundtrip(&resolved) {
        Message::TripwireResolved {
            hold_id,
            discard,
            paths,
            done,
        } => {
            assert_eq!(hold_id, "h1");
            assert!(discard);
            assert!(done);
            assert_eq!(paths, vec![PathBuf::from("a"), PathBuf::from("b")]);
        }
        other => panic!("expected TripwireResolved, got {other:?}"),
    }
}
