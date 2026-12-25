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

/// HTTP/3 settings advertised locally or received from a peer.
/// Local constructors always advertise Extended CONNECT support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub(crate) values: HashMap<VarInt, VarInt>,
}

impl Settings {
    pub fn new(
        max_field_section_size: VarInt,
        max_table_capacity: VarInt,
        blocked_streams: VarInt,
    ) -> Self {
        Self {
            values: HashMap::from([
                (SETTINGS_ENABLE_CONNECT_PROTOCOL.into(), 1u32.into()),
                (SETTINGS_QPACK_MAX_TABLE_CAPACITY.into(), max_table_capacity),
                (
                    SETTINGS_MAX_FIELD_SECTION_SIZE.into(),
                    max_field_section_size,
                ),
                (SETTINGS_QPACK_BLOCKED_STREAMS.into(), blocked_streams),
            ]),
        }
    }

    /// Return the advertised value for a SETTINGS identifier, without applying defaults.
    /// Missing identifiers and IDs outside the QUIC variable-integer range return `None`.
    /// Unknown extension identifiers can be queried in the same way as known settings.
    pub fn get(&self, id: u64) -> Option<u64> {
        let id = VarInt::try_from(id).ok()?;
        self.values.get(&id).map(|value| value.inner())
    }
}

impl Default for Settings {
    #[cfg(target_os = "espidf")]
    fn default() -> Self {
        Self::new(VarInt::from_u32(2 * 1024), 0u32.into(), 0u32.into())
    }

    #[cfg(not(target_os = "espidf"))]
    fn default() -> Self {
        Self::new(VarInt::from_u32(64 * 1024), 4096u32.into(), 16u32.into())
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
