use std::io;

use crate::{H3Error, H3ErrorCode};

#[test]
fn conversions_preserve_protocol_errors_and_cover_every_registered_code() {
    let stream = H3ErrorCode::RequestRejected.stream("rejected");
    assert!(matches!(stream, H3Error::Stream(_)));
    let connection = H3ErrorCode::IdError.connection("id");
    assert!(matches!(connection, H3Error::Connection(_)));
    assert_eq!(H3ErrorCode::from(connection.clone()), H3ErrorCode::IdError);
    assert_eq!(H3ErrorCode::from(io::Error::other(connection)), H3ErrorCode::IdError);
    for code in 0x100..=0x110 {
        assert_eq!(H3ErrorCode::try_from(code).unwrap().as_u64(), code);
    }
    for code in 0x200..=0x202 {
        assert_eq!(H3ErrorCode::try_from(code).unwrap().as_u64(), code);
    }
    assert_eq!(H3ErrorCode::try_from(42), Err(42));
    assert_eq!(H3ErrorCode::NoError.to_string(), "NoError (0x100)");
}

#[test]
fn termination_preserves_the_reason_without_retaining_the_transport_error() {
    use std::error::Error;

    let transport = H3Error::from(&io::Error::other("idle timeout"));
    assert_eq!(transport, H3ErrorCode::InternalError.connection("idle timeout"));
    assert!(transport.source().is_none());
}
