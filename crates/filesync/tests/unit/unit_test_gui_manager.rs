use super::*;

#[test]
fn awaiting_approval_errors_map_to_status_and_retry_delay() {
    assert!(is_awaiting_approval_error("awaiting_approval"));
    assert!(is_awaiting_approval_error("ApprovalPending"));
    assert!(is_awaiting_approval_error("x awaiting_approval y"));
    assert!(!is_awaiting_approval_error(""));
    assert!(!is_awaiting_approval_error("connection refused"));

    let delay = APPROVAL_RETRY_DELAY.as_secs();
    assert!((10..=30).contains(&delay), "delay={delay}");

    let connecting = ClientShareStatus::Connecting;
    assert_eq!(
        session_error_status("awaiting_approval", &connecting),
        ConnectionStatus::AwaitingApproval
    );
    assert_eq!(
        session_error_status("ApprovalPending", &connecting),
        ConnectionStatus::AwaitingApproval
    );
}

#[test]
fn other_session_errors_keep_existing_status_mapping() {
    let connecting = ClientShareStatus::Connecting;
    assert_eq!(
        session_error_status("connection refused", &connecting),
        ConnectionStatus::Error("connection refused".into())
    );
    assert_eq!(
        session_error_status(
            "anything",
            &ClientShareStatus::Offline("share_offline".into())
        ),
        ConnectionStatus::Error("Offline".into())
    );
    assert_eq!(
        session_error_status(
            "anything",
            &ClientShareStatus::HardError("x".into())
        ),
        ConnectionStatus::Error("Error".into())
    );
    assert_eq!(
        session_error_status("anything", &ClientShareStatus::Revoked),
        ConnectionStatus::Error("Revoked".into())
    );
}
