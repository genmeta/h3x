use std::io;

use crate::{H3Error, H3ErrorCode};

#[test]
fn conversions_preserve_protocol_errors_and_cover_every_registered_code() {
    let stream = H3ErrorCode::RequestRejected.stream("rejected");
    assert!(matches!(stream, H3Error::Stream(_)));
    let connection = H3ErrorCode::IdError.connection("id");
    assert!(matches!(connection, H3Error::Connection(_)));
    assert_eq!(H3ErrorCode::from(connection.clone()), H3ErrorCode::IdError);
    assert_eq!(
        H3ErrorCode::from(io::Error::other(connection)),
        H3ErrorCode::IdError
    );
    for code in 0x100..=0x110 {
        assert_eq!(H3ErrorCode::try_from(code).unwrap().as_u64(), code);
    }
    for code in 0x200..=0x202 {
        assert_eq!(H3ErrorCode::try_from(code).unwrap().as_u64(), code);
    }
    assert_eq!(H3ErrorCode::try_from(42), Err(42));
    assert_eq!(H3ErrorCode::NoError.to_string(), "NoError (0x100)");
}
