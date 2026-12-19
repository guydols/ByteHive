use super::*;
use std::collections::VecDeque;

struct ScriptReader {
    steps: VecDeque<io::Result<Vec<u8>>>,
}

impl ScriptReader {
    fn new(steps: Vec<io::Result<Vec<u8>>>) -> Self {
        Self {
            steps: steps.into(),
        }
    }

    fn eof() -> Self {
        Self::new(vec![Ok(Vec::new())])
    }
}

impl Read for ScriptReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let step = self.steps.pop_front().unwrap_or_else(|| Ok(Vec::new()));
        match step {
            Ok(data) if data.is_empty() => Ok(0),
            Ok(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.steps.push_front(Ok(data[n..].to_vec()));
                }
                Ok(n)
            }
            Err(e) => Err(e),
        }
    }
}

fn frame_bytes(msg: &Message) -> Vec<u8> {
    protocol::serialise_message(msg).unwrap()
}

#[test]
fn frame_reader_handles_eof_oversize_timeouts_and_errors() {
    // EOF while reading header.
    let mut reader = FrameReader::new();
    let err = reader.poll(&mut ScriptReader::eof()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // Header timeout and other error.
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "timeout",
    ))]);
    assert!(reader.poll(&mut r).unwrap().is_none());
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "nope",
    ))]);
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    // Oversized header.
    let mut reader = FrameReader::new();
    let bad_len = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
    let mut r = ScriptReader::new(vec![Ok(bad_len)]);
    let err = reader.poll(&mut r).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("MAX_FRAME_BYTES"));

    // Body EOF.
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Ok(vec![0, 0, 0, 4]), Ok(Vec::new())]);
    let err = reader.poll(&mut r).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // Body timeout then recovery on the next poll, then a second frame.
    let full = frame_bytes(&Message::SyncComplete);
    let second = frame_bytes(&Message::Ping);
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![
        Ok(full[..4].to_vec()),
        Err(io::Error::new(io::ErrorKind::TimedOut, "slow")),
        Ok(full[4..].to_vec()),
        Ok(second),
    ]);
    assert!(reader.poll(&mut r).unwrap().is_none());
    assert!(matches!(
        reader.poll(&mut r).unwrap(),
        Some(Message::SyncComplete)
    ));
    assert!(matches!(reader.poll(&mut r).unwrap(), Some(Message::Ping)));
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    // Body intermediate error.
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![
        Ok(vec![0, 0, 0, 4]),
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "bad")),
    ]);
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    // Invalid compressed body and invalid bincode payload.
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Ok(vec![0, 0, 0, 4]), Ok(vec![0, 0, 0, 0])]);
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    let garbage = lz4_flex::compress_prepend_size(&[0xff, 0xff, 0xff, 0xff]);
    let mut hdr = (garbage.len() as u32).to_be_bytes().to_vec();
    hdr.extend_from_slice(&garbage);
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Ok(hdr)]);
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    // Body shorter than the 4-byte LZ4 decompressed-size prefix.
    let mut reader = FrameReader::new();
    let mut r = ScriptReader::new(vec![Ok(vec![0, 0, 0, 2]), Ok(vec![1, 2])]);
    assert_eq!(
        reader.poll(&mut r).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    // Tiny compressed body claiming a huge decompressed payload must be
    // rejected from the size prefix without allocating/decompressing.
    for declared in [protocol::MAX_DECOMPRESSED_BYTES + 1, u32::MAX as usize] {
        let mut body = (declared as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0u8; 8]);
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        let mut reader = FrameReader::new();
        let mut r = ScriptReader::new(vec![Ok(frame)]);
        let err = reader.poll(&mut r).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("MAX_DECOMPRESSED_BYTES"),
            "unexpected error for declared size {declared}: {err}"
        );
    }
}
