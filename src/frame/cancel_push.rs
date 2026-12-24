use bytes::BufMut;
use qbase::{
    sid::StreamId,
    varint::{VarInt, WriteVarInt},
};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{EncodeSize, Frame, FrameType, GetFrameType, Write, WriteFrameType};
use crate::H3ErrorCode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CancelPush {
    pub(crate) push_id: StreamId,
}

/// Read the payload after Type and Length have already been consumed.
impl Frame<CancelPush> {
    pub(crate) async fn be_frame<T: AsyncRead + Unpin + ?Sized>(
        reader: &mut T,
        length: VarInt,
    ) -> std::io::Result<Self> {
        if length.inner() > VarInt::MAX_SIZE as u64 {
            return Err(H3ErrorCode::FrameError
                .connection("CANCEL_PUSH payload exceeds the maximum identifier size")
                .into());
        }
        let mut payload = reader.take(length.inner());
        let id = VarInt::read_from(&mut payload).await?.ok_or_else(|| {
            std::io::Error::other(
                H3ErrorCode::FrameError
                    .connection("CANCEL_PUSH payload is missing a complete identifier"),
            )
        })?;
        if payload.limit() != 0 {
            return Err(H3ErrorCode::FrameError
                .connection("CANCEL_PUSH payload has trailing bytes")
                .into());
        }
        Ok(Self {
            length,
            payload: CancelPush { push_id: id.into() },
        })
    }
}

impl GetFrameType for CancelPush {
    fn frame_type(&self) -> FrameType {
        FrameType::CancelPush
    }
}

impl EncodeSize for CancelPush {
    fn encoding_size(&self) -> usize {
        self.push_id.encoding_size()
    }
}

impl<B: BufMut> Write<Frame<CancelPush>> for B {
    fn put_frame(&mut self, frame: &Frame<CancelPush>) {
        self.put_frame_type(&frame.frame_type());
        self.put_varint(&frame.length);
        self.put_varint(&VarInt::from(frame.payload.push_id));
    }
}
