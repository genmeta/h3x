//! Outgoing headers, encoder-stream instructions, and feedback from the peer decoder.
use std::collections::{HashMap, VecDeque};

use bytes::{Buf, Bytes, BytesMut};
use qbase::varint::VARINT_MAX;
use tokio::sync::mpsc;

use super::{
    Field, Settings,
    codec::{
        field::{FieldLineRepr, FieldSectionPrefix, WriteField},
        instruction::{DecoderInstruction, EncoderInstruction, WriteInstruction},
    },
    should_never_index, table,
    table::DynamicTable,
};
use crate::{H3Error, H3ErrorCode, Result, frame::MAX_BUFFERED_FRAME_PAYLOAD};

type FieldLine<'a> = FieldLineRepr<&'a [u8]>;

pub(crate) type Batch = Vec<EncoderInstruction>;
pub(crate) type Instructions = mpsc::Receiver<Batch>;
pub(super) type OnInstruction = Box<dyn Fn(Batch) -> Result<()> + Send + Sync>;

pub(crate) struct Encoder {
    state: State,
    completed: u64,
}

impl Encoder {
    pub(crate) fn new(peer: Settings) -> Result<Self> {
        Ok(Self {
            state: State::new(
                peer,
                Box::new(|_| {
                    Err(H3ErrorCode::InternalError
                        .connection("instruction callback is not registered"))
                }),
            )?,
            completed: 0,
        })
    }

    pub(crate) fn on_instruction(
        &mut self,
        callback: impl Fn(Batch) -> Result<()> + Send + Sync + 'static,
    ) {
        self.state.on_instruction = Box::new(callback);
    }

    pub(crate) fn record_insert_written(&mut self) {
        self.completed += 1;
    }

    pub(crate) fn configure(&mut self, peer: Settings, max_fields: u64) -> Result<()> {
        self.state.configure(peer, max_fields)
    }

    /// A full instruction queue retries the same fields without dynamic references.
    pub(crate) fn encode<'a, I>(&mut self, id: u64, fields: impl Fn() -> I) -> Result<Bytes>
    where
        I: IntoIterator<Item = Field<&'a [u8]>>,
    {
        self.state.encode(id, fields)
    }

    pub(crate) fn on_decoder_instruction(&mut self, instruction: DecoderInstruction) -> Result<()> {
        self.state
            .on_decoder_instruction(instruction, self.completed)
    }
}

// Sending state and dynamic reference lifetime, RFC 9204 section 2.1.

/// Local capacity budget, independent of the maximum advertised by the peer.
#[cfg(target_os = "espidf")]
const MAX_ENCODER_TABLE_CAPACITY: u64 = 4 * 1024;
#[cfg(not(target_os = "espidf"))]
const MAX_ENCODER_TABLE_CAPACITY: u64 = 64 * 1024;

/// Budget for the estimated reference metadata retained until section ACKs arrive.
#[cfg(target_os = "espidf")]
const MAX_UNACKED_SECTION_METADATA_BYTES: usize = 4 * 1024;
#[cfg(not(target_os = "espidf"))]
const MAX_UNACKED_SECTION_METADATA_BYTES: usize = 64 * 1024;

/// Connection-scoped encoder; contains no transport handles or async operations.
pub(super) struct State {
    table: DynamicTable,
    /// Cumulative insertions acknowledged by peer feedback, never table length.
    known_received_count: u64,
    max_blocked_streams: u64,
    max_field_section_size: u64,
    /// Key: QUIC stream ID. Value: its unacknowledged sections in sending order.
    /// Only sections with RIC > 0 retain dynamic references.
    unacked_sections_by_stream: HashMap<u64, VecDeque<UnackedSection>>,
    pub(super) on_instruction: OnInstruction,
}

/// A Section ACK releases the oldest such record on its stream.
struct UnackedSection {
    required_insert_count: u64,
    /// Distinct absolute indices, including references that use only an entry's name.
    references: Vec<u64>,
}

impl State {
    /// Start with an empty table, capacity 0, KRC 0, and no outstanding references.
    /// Pass default peer settings until SETTINGS arrives; all integer limits are 62-bit.
    pub(super) fn new(peer: Settings, on_instruction: OnInstruction) -> Result<Self> {
        if peer.blocked_streams > VARINT_MAX {
            return Err(H3ErrorCode::SettingsError
                .connection("QPACK blocked-stream limit exceeds the QUIC variable-integer range"));
        }
        Ok(Self {
            table: DynamicTable::new(peer.max_table_capacity)?,
            known_received_count: 0,
            max_blocked_streams: peer.blocked_streams,
            max_field_section_size: VARINT_MAX,
            unacked_sections_by_stream: HashMap::new(),
            on_instruction,
        })
    }

    pub(super) fn configure(&mut self, peer: Settings, max_fields: u64) -> Result<()> {
        self.apply_peer_settings(peer)?;
        self.max_field_section_size = max_fields;
        // Preserve the peer maximum for Required Insert Count arithmetic.
        let capacity = peer.max_table_capacity.min(MAX_ENCODER_TABLE_CAPACITY);
        if capacity != 0 {
            self.queue_instruction(EncoderInstruction::SetDynamicTableCapacity(capacity))?;
        }
        Ok(())
    }

    /// Apply peer limits after the connection validates SETTINGS sequencing and 0-RTT.
    fn apply_peer_settings(&mut self, peer: Settings) -> Result<()> {
        if peer.blocked_streams > VARINT_MAX
            || peer.blocked_streams < self.potentially_blocked_streams() as u64
        {
            return Err(H3ErrorCode::SettingsError
                .connection("QPACK blocked-stream limit exceeds the QUIC variable-integer range"));
        }
        self.table.set_max_capacity(peer.max_table_capacity)?;
        self.max_blocked_streams = peer.blocked_streams;
        Ok(())
    }

    /// Commit and queue an update; Ok(false) means eviction is blocked by retained references.
    fn queue_instruction(&mut self, instruction: EncoderInstruction) -> Result<bool> {
        let original_table = self.table.clone();
        let mut instructions = Vec::new();
        let queued = self.queue_update(instruction, &[], &mut instructions)?;
        if queued && let Err(error) = (self.on_instruction)(instructions) {
            self.table = original_table;
            return Err(error);
        }
        Ok(queued)
    }

    fn queue_update(
        &mut self,
        instruction: EncoderInstruction,
        protected: &[u64],
        instructions: &mut Vec<EncoderInstruction>,
    ) -> Result<bool> {
        if self.table.max_capacity() == 0 {
            return Err(H3ErrorCode::QpackEncoderStreamError
                .connection("cannot update a dynamic table with zero maximum capacity"));
        }
        Vec::new().put_encoder_instruction(&instruction)?; // Validate wire limits before committing any table changes.
        // ponytail: preview on cloned table metadata; use an eviction plan if profiling warrants it.
        let mut next = self.table.clone();
        next.apply(instruction.clone())?;
        for absolute in self.table.oldest_index()..next.oldest_index() {
            if protected.contains(&absolute) || !self.is_evictable(absolute) {
                return Ok(false);
            }
        }
        self.table = next;
        instructions.push(instruction);
        Ok(true)
    }

    /// Apply QPACK feedback, update KRC, and release acknowledged or cancelled references.
    pub(super) fn on_decoder_instruction(
        &mut self,
        instruction: DecoderInstruction,
        completed_insert_count: u64,
    ) -> Result<()> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment(stream_id) => {
                let sections = self
                    .unacked_sections_by_stream
                    .get_mut(&stream_id)
                    .ok_or_else(|| {
                        H3ErrorCode::QpackDecoderStreamError
                            .connection("acknowledgement refers to an unknown stream")
                    })?;
                let section = sections.front().ok_or_else(|| {
                    H3ErrorCode::QpackDecoderStreamError
                        .connection("acknowledgement has no outstanding field section")
                })?;
                if section.required_insert_count > completed_insert_count {
                    return Err(H3ErrorCode::QpackDecoderStreamError.connection(
                        "acknowledgement refers to inserts that have not been written",
                    ));
                }
                self.known_received_count =
                    self.known_received_count.max(section.required_insert_count);
                sections.pop_front();
                if sections.is_empty() {
                    self.unacked_sections_by_stream.remove(&stream_id);
                }
            }
            DecoderInstruction::StreamCancellation(stream_id) => {
                if stream_id > VARINT_MAX {
                    return Err(H3ErrorCode::QpackDecoderStreamError.connection(
                        "cancelled stream ID exceeds the QUIC variable-integer range",
                    ));
                }
                self.unacked_sections_by_stream.remove(&stream_id);
            }
            DecoderInstruction::InsertCountIncrement(increment) => {
                self.known_received_count = self
                    .known_received_count
                    .checked_add(increment)
                    .filter(|&count| increment != 0 && count <= completed_insert_count)
                    .ok_or_else(|| H3ErrorCode::QpackDecoderStreamError.connection("insert-count increment is zero, overflows, or exceeds completed writes"))?;
            }
        }
        Ok(())
    }

    /// Count distinct streams with any outstanding section whose RIC exceeds KRC.
    fn potentially_blocked_streams(&self) -> usize {
        self.unacked_sections_by_stream
            .values()
            .filter(|sections| {
                sections
                    .iter()
                    .any(|section| section.required_insert_count > self.known_received_count)
            })
            .count()
    }

    /// The entry must exist; unacknowledged entries additionally require a free blocked
    /// stream slot unless this stream already occupies one (section 2.1.2).
    fn can_reference(&self, stream_id: u64, absolute: u64) -> bool {
        self.table.get(absolute).is_some()
            && (absolute < self.known_received_count
                || self
                    .unacked_sections_by_stream
                    .get(&stream_id)
                    .is_some_and(|sections| {
                        sections.iter().any(|section| {
                            section.required_insert_count > self.known_received_count
                        })
                    })
                || (self.potentially_blocked_streams() as u64) < self.max_blocked_streams)
    }

    /// Entry exists, absolute < KRC, and no outstanding section references it (2.1.1).
    /// ponytail: scan outstanding references initially; add per-entry counts if profiling warrants it.
    fn is_evictable(&self, absolute: u64) -> bool {
        absolute < self.known_received_count
            && self.table.get(absolute).is_some()
            && !self
                .unacked_sections_by_stream
                .values()
                .flatten()
                .any(|section| section.references.contains(&absolute))
    }
}

impl State {
    fn encode<'a, I>(&mut self, stream_id: u64, fields: impl Fn() -> I) -> Result<Bytes>
    where
        I: IntoIterator<Item = Field<&'a [u8]>>,
    {
        if stream_id > VARINT_MAX {
            return Err(H3ErrorCode::InternalError
                .stream("encoded stream ID exceeds the QUIC variable-integer range"));
        }
        // Keep rollback local to this synchronous call; Bytes clones share string storage.
        let original_table = self.table.clone();
        let original_sections = self
            .unacked_sections_by_stream
            .get(&stream_id)
            .map_or(0, VecDeque::len);
        let mut instructions = Vec::new();
        let mut queue_full = false;
        let result: Result<Bytes> = self
            .encode_fields(stream_id, fields(), &mut instructions, true)
            .map_err(H3Error::stream)
            .and_then(|wire| {
                if !instructions.is_empty()
                    && let Err(error) = (self.on_instruction)(instructions)
                {
                    queue_full = error.code == H3ErrorCode::ExcessiveLoad;
                    return Err(error.connection());
                }
                Ok(wire)
            });
        match result {
            Ok(wire) => Ok(wire),
            Err(error) => {
                self.table = original_table;
                if let Some(sections) = self.unacked_sections_by_stream.get_mut(&stream_id) {
                    sections.truncate(original_sections);
                    if sections.is_empty() {
                        self.unacked_sections_by_stream.remove(&stream_id);
                    }
                }
                if queue_full {
                    self.encode_fields(stream_id, fields(), &mut Vec::new(), false)
                        .map_err(H3Error::stream)
                } else {
                    Err(error)
                }
            }
        }
    }

    fn encode_fields<'a>(
        &mut self,
        stream_id: u64,
        fields: impl IntoIterator<Item = Field<&'a [u8]>>,
        instructions: &mut Vec<EncoderInstruction>,
        queue_available: bool,
    ) -> Result<Bytes> {
        let base = self.table.insert_count();
        // Reserve two prefixed integers. Without dynamic references both are one-byte zeros.
        let dynamic = queue_available && self.table.capacity() != 0;
        let prefix_space = if dynamic { 2 * 10 } else { 2 };
        let mut wire = BytesMut::with_capacity(64);
        wire.resize(prefix_space, 0);
        let mut size = 0usize;
        let mut references = Vec::new();
        // Bound retained metadata even when a peer confirms insertions but withholds ACKs.
        let retained: usize = self
            .unacked_sections_by_stream
            .values()
            .flatten()
            .map(|section| 32 + section.references.capacity() * 8)
            .sum();
        let max_references = MAX_UNACKED_SECTION_METADATA_BYTES.saturating_sub(retained + 32) / 8;
        for mut field in fields {
            size = size
                .checked_add(field.name.len())
                .and_then(|v| v.checked_add(field.value.len()))
                .and_then(|v| v.checked_add(32))
                .filter(|&v| v as u64 <= self.max_field_section_size)
                .ok_or_else(|| {
                    H3ErrorCode::ExcessiveLoad.stream("field section exceeds the peer size limit")
                })?;
            field.never_index |= should_never_index(field.name);
            if !field.never_index
                && let Some(index) = table::find_index(field.name, field.value)
            {
                wire.put_field_line(&FieldLine::Indexed {
                    static_table: true,
                    index: index as u64,
                })?;
                continue;
            }
            let allow_dynamic = dynamic && references.len() < max_references;
            let existing = self.table.find_index(field.name, field.value);
            let mut full_index = existing.filter(|&id| {
                allow_dynamic && !field.never_index && self.can_reference(stream_id, id)
            });
            if allow_dynamic
                && !field.never_index
                && existing.is_none()
                && field.name.len() as u64 + field.value.len() as u64 + 32 <= self.table.capacity()
                && self.table.insert_count() < VARINT_MAX
            {
                let instruction = if let Some(index) = table::find_name(field.name) {
                    EncoderInstruction::InsertWithNameReference {
                        static_table: true,
                        index: index as u64,
                        value: Bytes::copy_from_slice(field.value),
                    }
                } else if let Some(absolute) = self.table.find_name(field.name) {
                    EncoderInstruction::InsertWithNameReference {
                        static_table: false,
                        index: self.table.insert_count() - 1 - absolute,
                        value: Bytes::copy_from_slice(field.value),
                    }
                } else {
                    EncoderInstruction::InsertWithLiteralName {
                        name: Bytes::copy_from_slice(field.name),
                        value: Bytes::copy_from_slice(field.value),
                    }
                };
                let absolute = self.table.insert_count();
                if self.queue_update(instruction, &references, instructions)?
                    && self.can_reference(stream_id, absolute)
                {
                    full_index = Some(absolute);
                }
            }
            let line = if let Some(absolute) = full_index {
                references.push(absolute);
                if absolute < base {
                    FieldLine::Indexed {
                        static_table: false,
                        index: base - 1 - absolute,
                    }
                } else {
                    FieldLine::IndexedPostBase {
                        index: absolute - base,
                    }
                }
            } else if let Some(index) = table::find_name(field.name) {
                FieldLine::LiteralWithNameReference {
                    never_index: field.never_index,
                    static_table: true,
                    index: index as u64,
                    value: field.value,
                }
            } else if let Some(absolute) = self
                .table
                .find_name(field.name)
                .filter(|&id| allow_dynamic && self.can_reference(stream_id, id))
            {
                references.push(absolute);
                if absolute < base {
                    FieldLine::LiteralWithNameReference {
                        never_index: field.never_index,
                        static_table: false,
                        index: base - 1 - absolute,
                        value: field.value,
                    }
                } else {
                    FieldLine::LiteralWithPostBaseNameReference {
                        never_index: field.never_index,
                        index: absolute - base,
                        value: field.value,
                    }
                }
            } else {
                FieldLine::Literal(field)
            };
            wire.put_field_line(&line)?;
        }
        references.sort_unstable();
        references.dedup();
        references.shrink_to_fit();
        let required_insert_count = references.last().map_or(0, |id| id + 1);
        let prefix = FieldSectionPrefix {
            required_insert_count,
            base: if required_insert_count == 0 { 0 } else { base },
        };
        // Right-align the prefix without moving the encoded field lines.
        let mut space = &mut wire[..prefix_space];
        space.put_field_section_prefix(&prefix, self.table.max_capacity())?;
        let unused = space.len();
        wire.copy_within(..prefix_space - unused, unused);
        wire.advance(unused);
        if wire.len() > MAX_BUFFERED_FRAME_PAYLOAD {
            return Err(H3ErrorCode::ExcessiveLoad
                .connection("encoded field section exceeds the buffer limit"));
        }
        if required_insert_count != 0 {
            self.unacked_sections_by_stream
                .entry(stream_id)
                .or_default()
                .push_back(UnackedSection {
                    required_insert_count,
                    references,
                });
        }
        Ok(wire.freeze())
    }
}
