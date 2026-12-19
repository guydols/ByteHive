use super::*;

#[test]
fn map_io_maps_all_error_kinds() {
    let cases = [
        (io::Error::new(io::ErrorKind::NotFound, "nf"), 404),
        (io::Error::new(io::ErrorKind::NotADirectory, "nad"), 404),
        (io::Error::new(io::ErrorKind::InvalidInput, "inv"), 400),
        (io::Error::new(io::ErrorKind::InvalidData, "data"), 400),
        (
            io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            403,
        ),
        (io::Error::from_raw_os_error(40), 404),
        (io::Error::new(io::ErrorKind::Other, "boom"), 500),
    ];
    for (err, expected) in cases {
        let resp = map_io(err);
        assert_eq!(
            resp.status,
            expected,
            "body: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
    assert_eq!(forbidden().status, 403);
    let conflict = conflict_note("c".into(), "h".into());
    assert_eq!(conflict.status, 409);
    let large = payload_too_large("too big".into());
    assert_eq!(large.status, 413);
}
