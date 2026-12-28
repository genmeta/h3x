use std::sync::Arc;

use dmaterial::{role::Client, varint::VarInt};

use super::{Io, TestTransport, connection};
use crate::{
    ArcQpack, H3Error, H3ErrorCode, Role, Settings,
    control::Control,
    frame::{self, Control as ControlFrame, Frame, WriteControl as _},
    qpack::Field,
    stream::ArcH3Streams,
    unit::borrow_fields,
};

fn vi(value: u64) -> VarInt {
    VarInt::try_from(value).unwrap()
}

fn streams(qpack: &ArcQpack) -> ArcH3Streams<TestTransport, Client> {
    ArcH3Streams::new(TestTransport::new(None, None), qpack.clone())
}

#[tokio::test(start_paused = true)]
async fn extended_connect_waiter_preserves_the_connection_error_before_settings() {
    use tokio::{
        io::AsyncWriteExt,
        time::{Duration, timeout},
    };

    let id = dmaterial::StreamId::from(vi(0));
    let reader = Io { pending_read: true, ..Io::default() };
    let conn = connection(TestTransport::new(Some((id, (reader, Io::default()))), None));
    let (mut request, response) = conn.connect("/chat").await.unwrap();
    request.set_protocol("websocket");
    request.flush().await.unwrap();
    tokio::task::yield_now().await;
    let expected = H3ErrorCode::SettingsError.connection("invalid settings");
    conn.close(expected.code.into(), &expected.reason).await;
    assert_eq!(timeout(Duration::from_secs(1), response.head_ready()).await.unwrap(), Err(expected));
}

#[test]
fn control_writer_preserves_embedded_protocol_errors() {
    let protocol = H3ErrorCode::InternalError.connection("embedded");
    assert_eq!(
        H3Error::from_io(std::io::Error::other(protocol.clone()), H3ErrorCode::ClosedCriticalStream,).connection(),
        protocol
    );
    let wrapped = std::io::Error::other(Arc::new(std::io::Error::other(protocol.clone())));
    assert_eq!(H3Error::from_io(wrapped, H3ErrorCode::ClosedCriticalStream).connection(), protocol);
}

#[tokio::test]
async fn peer_settings_limit_subsequent_encoding_only() {
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let fields = [Field { name: "x-test".into(), value: "value".into(), never_index: false }];
    let encoded = qpack.encode(0, borrow_fields(&fields)).unwrap();
    let mut wire = Vec::new();
    wire.put_control(&ControlFrame::Settings(Frame::new(Settings::new(vi(0), vi(0), vi(0))).unwrap()));
    let error = Control::recv_control_stream(
        &mut wire.as_slice(),
        Role::Client,
        &qpack,
        &streams(&qpack),
        &Default::default(),
        &|_| {},
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, H3ErrorCode::ClosedCriticalStream);
    assert_eq!(qpack.encode(4, borrow_fields(&fields)).unwrap_err().code, H3ErrorCode::ExcessiveLoad);
    assert!(qpack.decode(0, encoded, |decoded| Ok(decoded.eq(fields.iter().cloned()))).await.unwrap());
}

#[tokio::test]
async fn receive_control_skips_unknown_and_delivers_decreasing_goaway() {
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let client = streams(&qpack);
    let observed = std::sync::Mutex::new(Vec::new());
    let mut wire = vec![4, 0];
    wire.put_control(&ControlFrame::Unknown { ty: vi(42), length: vi(3) });
    wire.extend_from_slice(b"ext");
    for id in [8, 8, 4] {
        wire.put_control(&ControlFrame::Goaway(Frame::new(frame::Goaway { id: vi(id) }).unwrap()));
    }
    let error = Control::recv_control_stream(
        &mut wire.as_slice(),
        Role::Client,
        &qpack,
        &client,
        &Default::default(),
        &|frame| observed.lock().unwrap().push(frame.id.inner()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, H3ErrorCode::ClosedCriticalStream);
    assert_eq!(*observed.lock().unwrap(), [8, 4]);
    let error = client.open_bi().await.err().unwrap();
    assert_eq!(error.code, H3ErrorCode::RequestRejected);
    assert!(error.reason.contains(&dmaterial::StreamId::from(vi(4)).to_string()));
}

#[tokio::test]
async fn receive_control_rejects_missing_duplicate_and_invalid_frames() {
    for (wire, expected) in [
        (&[7, 1, 0][..], H3ErrorCode::MissingSettings),
        (&[0, 0][..], H3ErrorCode::MissingSettings),
        (&[42, 0][..], H3ErrorCode::MissingSettings),
        (&[4, 0, 4, 0][..], H3ErrorCode::FrameUnexpected),
        (&[4, 0, 7, 1, 1][..], H3ErrorCode::IdError),
        (&[4, 0, 7, 1, 2][..], H3ErrorCode::IdError),
        (&[4, 0, 7, 1, 0, 7, 1, 4][..], H3ErrorCode::IdError),
        (&[4, 0, 13, 1, 0][..], H3ErrorCode::IdError),
        (&[4, 0, 3, 1, 0][..], H3ErrorCode::IdError),
        (&[4, 0, 42, 2, 1][..], H3ErrorCode::ClosedCriticalStream),
    ] {
        let qpack = ArcQpack::new(&Settings::default()).unwrap();
        let error = Control::recv_control_stream(
            &mut &*wire,
            Role::Client,
            &qpack,
            &streams(&qpack),
            &Default::default(),
            &|_| {},
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, expected, "{wire:?}");
    }
}
