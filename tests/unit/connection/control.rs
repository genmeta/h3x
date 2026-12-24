use std::sync::Arc;

use qbase::{role::Client, varint::VarInt};

use super::TestTransport;
use crate::{
    ArcQpack, Error, ErrorCode, Role, Settings,
    control::Control,
    frame::{self, Control as ControlFrame, Frame, WriteControl as _},
    qpack::Field,
    stream::ArcH3Streams,
};

fn vi(value: u64) -> VarInt {
    VarInt::try_from(value).unwrap()
}

fn streams(qpack: &ArcQpack) -> ArcH3Streams<TestTransport, Client> {
    ArcH3Streams::new(TestTransport::new(None, None), qpack.clone())
}

#[test]
fn control_writer_preserves_embedded_protocol_errors() {
    let protocol = ErrorCode::InternalError.connection("embedded");
    assert_eq!(
        Error::from_io(
            std::io::Error::other(protocol.clone()),
            ErrorCode::ClosedCriticalStream,
        )
        .connection(),
        protocol
    );
    let wrapped = std::io::Error::other(Arc::new(std::io::Error::other(protocol.clone())));
    assert_eq!(
        Error::from_io(wrapped, ErrorCode::ClosedCriticalStream).connection(),
        protocol
    );
}

#[tokio::test]
async fn peer_settings_limit_subsequent_encoding_only() {
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let fields = vec![Field {
        name: "x-test".into(),
        value: "value".into(),
        never_index: false,
    }];
    let encoded = qpack.encode(0, fields.clone()).unwrap();
    let mut wire = Vec::new();
    wire.put_control(&ControlFrame::Settings(
        Frame::new(Settings::new(0, 0, 0).unwrap().0).unwrap(),
    ));
    let error = Control::recv_and_deliver_control_stream(
        &mut wire.as_slice(),
        Role::Client,
        &qpack,
        &streams(&qpack),
        &|_| {},
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ClosedCriticalStream);
    assert_eq!(
        qpack.encode(4, fields.clone()).unwrap_err().code,
        ErrorCode::ExcessiveLoad
    );
    assert_eq!(qpack.decode(0, encoded).await.unwrap(), fields);
}

#[tokio::test]
async fn receive_control_skips_unknown_and_delivers_decreasing_goaway() {
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let client = streams(&qpack);
    let observed = std::sync::Mutex::new(Vec::new());
    let mut wire = vec![4, 0];
    wire.put_control(&ControlFrame::Unknown {
        ty: vi(42),
        length: vi(3),
    });
    wire.extend_from_slice(b"ext");
    for id in [8, 8, 4] {
        wire.put_control(&ControlFrame::Goaway(
            Frame::new(frame::Goaway { id: vi(id) }).unwrap(),
        ));
    }
    let error = Control::recv_and_deliver_control_stream(
        &mut wire.as_slice(),
        Role::Client,
        &qpack,
        &client,
        &|frame| observed.lock().unwrap().push(frame.id.inner()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ClosedCriticalStream);
    assert_eq!(*observed.lock().unwrap(), [8, 4]);
    let error = client.open_bi().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::RequestRejected);
    assert!(
        error
            .reason
            .contains(&qbase::sid::StreamId::from(vi(4)).to_string())
    );
}

#[tokio::test]
async fn receive_control_rejects_missing_duplicate_and_invalid_frames() {
    for (wire, expected) in [
        (&[7, 1, 0][..], ErrorCode::MissingSettings),
        (&[0, 0][..], ErrorCode::MissingSettings),
        (&[42, 0][..], ErrorCode::MissingSettings),
        (&[4, 0, 4, 0][..], ErrorCode::FrameUnexpected),
        (&[4, 0, 7, 1, 1][..], ErrorCode::IdError),
        (&[4, 0, 7, 1, 2][..], ErrorCode::IdError),
        (&[4, 0, 7, 1, 0, 7, 1, 4][..], ErrorCode::IdError),
        (&[4, 0, 13, 1, 0][..], ErrorCode::IdError),
        (&[4, 0, 3, 1, 0][..], ErrorCode::IdError),
        (&[4, 0, 42, 2, 1][..], ErrorCode::ClosedCriticalStream),
    ] {
        let qpack = ArcQpack::new(&Settings::default()).unwrap();
        let error = Control::recv_and_deliver_control_stream(
            &mut &*wire,
            Role::Client,
            &qpack,
            &streams(&qpack),
            &|_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, expected, "{wire:?}");
    }
}
