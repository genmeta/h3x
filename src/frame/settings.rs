use std::collections::{HashMap, hash_map::Entry};

use bytes::BufMut;
use qbase::varint::{VarInt, WriteVarInt};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{
    EncodeSize, Frame, FrameType, GetFrameType, MAX_BUFFERED_FRAME_PAYLOAD, Write, WriteFrameType,
};
use crate::H3ErrorCode;

pub(crate) const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u32 = 0x01;
pub(crate) const SETTINGS_MAX_FIELD_SECTION_SIZE: u32 = 0x06;
pub(crate) const SETTINGS_QPACK_BLOCKED_STREAMS: u32 = 0x07;
pub(crate) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u32 = 0x08;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) values: HashMap<VarInt, VarInt>,
}

impl Settings {
    pub(crate) fn get(&self, id: u32, default: u64) -> u64 {
        self.values
            .get(&VarInt::from_u32(id))
            .map_or(default, |value| value.inner())
    }
}

pub(crate) async fn be_setting_frame<T: AsyncRead + Unpin + ?Sized>(
    reader: &mut T,
    length: VarInt,
) -> std::io::Result<Frame<Settings>> {
    if length.inner() > MAX_BUFFERED_FRAME_PAYLOAD as u64 {
        return Err(H3ErrorCode::ExcessiveLoad
            .connection("configured resource limit exceeded")
            .into());
    }
    let mut payload = reader.take(length.inner());
    let mut values = HashMap::new();
    while payload.limit() != 0 {
        let id = VarInt::read_from(&mut payload).await?.ok_or_else(|| {
            std::io::Error::other(
                H3ErrorCode::FrameError.connection("SETTINGS payload is missing an identifier"),
            )
        })?;
        let value = VarInt::read_from(&mut payload).await?.ok_or_else(|| {
            std::io::Error::other(
                H3ErrorCode::FrameError.connection("SETTINGS identifier has no value"),
            )
        })?;
        if matches!(id.inner(), 0x02..=0x05) || (id.inner() == 0x08 && value.inner() > 1) {
            return Err(H3ErrorCode::SettingsError
                .connection("reserved SETTINGS identifier or invalid ENABLE_CONNECT_PROTOCOL value")
                .into());
        }
        match values.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(_) => {
                return Err(H3ErrorCode::SettingsError
                    .connection("duplicate SETTINGS identifier")
                    .into());
            }
        }
    }
    Ok(Frame {
        length,
        payload: Settings { values },
    })
}

impl GetFrameType for Settings {
    fn frame_type(&self) -> FrameType {
        FrameType::Settings
    }
}

impl EncodeSize for Settings {
    fn encoding_size(&self) -> usize {
        self.values
            .iter()
            .map(|(id, value)| id.encoding_size() + value.encoding_size())
            .sum()
    }
}

impl<B: BufMut> Write<Frame<Settings>> for B {
    fn put_frame(&mut self, frame: &Frame<Settings>) {
        self.put_frame_type(&frame.frame_type());
        self.put_varint(&frame.length);
        for (id, value) in &frame.payload.values {
            self.put_varint(id);
            self.put_varint(value);
        }
    }
}
