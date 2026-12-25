//! Incoming headers, table updates from the peer encoder, and decoder-stream feedback.
use std::{
    collections::{HashMap, HashSet, VecDeque},
    task::{Context, Poll, Waker},
};

use qbase::varint::VARINT_MAX;

use super::{
    Field, Settings,
    codec::{
        field::{FieldSectionPrefix, be_field_line, be_field_section_prefix},
        instruction::{DecoderInstruction, EncoderInstruction},
    },
    table::DynamicTable,
};
use crate::{H3Error, H3ErrorCode, Result, frame::MAX_BUFFERED_FRAME_PAYLOAD};

pub(crate) type Batch = Vec<DecoderInstruction>;
// Bound actual instruction storage, rather than a small number of producer batches.
// Half remains available for synchronous reset/Drop/GOAWAY cancellation.
#[cfg(target_os = "espidf")]
pub(crate) const MAX_PENDING_FEEDBACK: usize = 4 * 1024 / size_of::<DecoderInstruction>();
#[cfg(not(target_os = "espidf"))]
pub(crate) const MAX_PENDING_FEEDBACK: usize = 64 * 1024 / size_of::<DecoderInstruction>();
const MAX_PENDING_ACKS: usize = MAX_PENDING_FEEDBACK / 2;

pub(crate) struct Decoder {
    table: DynamicTable,
    max_blocked_streams: u64,
    max_field_section_size: u64,
    waiting: HashMap<u64, (u64, usize, Waker)>,
    blocked_bytes: usize,
    max_blocked_bytes: usize,
    feedback: VecDeque<DecoderInstruction>,
    feedback_waker: Option<Waker>,
    // Highest insertion count committed to the ordered feedback stream.
    // Pending progress is derived from table.insert_count() minus this value.
    reported_insert_count: u64,
    decoding_stream: HashSet<u64>,
}

impl Decoder {
    pub(crate) fn new(local: Settings, max_blocked_bytes: usize, max_fields: u64) -> Result<Self> {
        if local.blocked_streams > VARINT_MAX {
            return Err(H3ErrorCode::SettingsError
                .connection("QPACK blocked-stream limit exceeds the QUIC variable-integer range"));
        }
        Ok(Self {
            table: DynamicTable::new(local.max_table_capacity)?,
            max_blocked_streams: local.blocked_streams,
            max_field_section_size: max_fields,
            waiting: HashMap::new(),
            blocked_bytes: 0,
            max_blocked_bytes,
            feedback: VecDeque::new(),
            feedback_waker: None,
            reported_insert_count: 0,
            decoding_stream: HashSet::new(),
        })
    }

    pub(crate) fn begin_decode(
        &mut self,
        id: u64,
        payload: &[u8],
    ) -> Result<(usize, FieldSectionPrefix)> {
        if id > VARINT_MAX {
            return Err(H3ErrorCode::InternalError.stream("invalid stream ID"));
        }
        if self.decoding_stream.contains(&id) {
            return Err(H3ErrorCode::RequestCancelled.stream("request cancelled"));
        }
        let (rest, prefix) = self.read_prefix(payload)?;
        let offset = payload.len() - rest.len();
        self.decoding_stream.insert(id);
        Ok((offset, prefix))
    }

    pub(crate) fn poll_registered_decode<T>(
        &mut self,
        cx: &mut Context<'_>,
        id: u64,
        prefix: FieldSectionPrefix,
        payload: &[u8],
        parse: impl FnOnce(&mut dyn Iterator<Item = Field>) -> T,
    ) -> Poll<Result<T>> {
        if !self.decoding_stream.contains(&id) {
            return Poll::Ready(Err(
                H3ErrorCode::RequestCancelled.stream("request cancelled")
            ));
        }
        let result = self.poll_decode(cx, id, prefix, payload, parse);
        if result.is_ready() {
            self.finish(id);
            self.decoding_stream.remove(&id);
        }
        result
    }

    pub(crate) fn cancel_registered(&mut self, id: u64) -> Result<Vec<Waker>> {
        if !self.decoding_stream.remove(&id) {
            return Ok(Vec::new());
        }
        self.cancel(vec![id])
    }

    fn read_prefix<'a>(&self, payload: &'a [u8]) -> Result<(&'a [u8], FieldSectionPrefix)> {
        if payload.len() > MAX_BUFFERED_FRAME_PAYLOAD {
            return Err(
                H3ErrorCode::ExcessiveLoad.stream("encoded field section exceeds the buffer limit")
            );
        }
        let (bytes, prefix) = be_field_section_prefix(
            payload,
            self.table.max_capacity(),
            self.table.insert_count(),
        )
        .map_err(H3Error::connection)?;
        if prefix.required_insert_count != 0 && bytes.is_empty() {
            return Err(H3ErrorCode::QpackDecompressionFailed
                .connection("nonzero Required Insert Count in an empty field section"));
        }
        Ok((bytes, prefix))
    }

    fn poll_decode<T>(
        &mut self,
        cx: &mut Context<'_>,
        id: u64,
        prefix: FieldSectionPrefix,
        bytes: &[u8],
        parse: impl FnOnce(&mut dyn Iterator<Item = Field>) -> T,
    ) -> Poll<Result<T>> {
        if prefix.required_insert_count <= self.table.insert_count() {
            // Validate even when feedback is full, but only invoke the parser on the final poll.
            let ready = self.can_acknowledge(prefix.required_insert_count);
            let parsed = self.decode_fields(prefix, bytes, |fields| ready.then(|| parse(fields)))?;
            if let Some(parsed) = parsed {
                if prefix.required_insert_count != 0 {
                    self.send_feedback(vec![DecoderInstruction::SectionAcknowledgment(id)])?;
                }
                return Poll::Ready(Ok(parsed));
            }
        }

        // A pending future may be polled again; only refresh its waker.
        if let Some((_, _, waker)) = self.waiting.get_mut(&id) {
            waker.clone_from(cx.waker());
            return Poll::Pending;
        }

        // Admit a newly blocked section within the advertised and local budgets.
        let insert_count = self.table.insert_count();
        let blocked = self
            .waiting
            .values()
            .filter(|(required, _, _)| *required > insert_count)
            .count();
        if prefix.required_insert_count > insert_count && blocked as u64 >= self.max_blocked_streams
        {
            return Poll::Ready(Err(H3ErrorCode::QpackDecompressionFailed
                .connection("peer exceeded the advertised QPACK blocked-stream limit")));
        }
        if bytes.len() > self.max_blocked_bytes - self.blocked_bytes {
            return Poll::Ready(Err(
                H3ErrorCode::ExcessiveLoad.stream("blocked field sections exceed the memory limit")
            ));
        }
        self.waiting.insert(
            id,
            (
                prefix.required_insert_count,
                bytes.len(),
                cx.waker().clone(),
            ),
        );
        self.blocked_bytes += bytes.len();
        Poll::Pending
    }

    pub(crate) fn on_encoder_instruction(
        &mut self,
        instruction: EncoderInstruction,
    ) -> Result<Vec<Waker>> {
        if self.table.max_capacity() == 0 {
            return Err(H3ErrorCode::QpackEncoderStreamError.connection(
                "dynamic-table instruction received with zero maximum table capacity",
            ));
        }
        self.table.apply(instruction)?;
        // Progress occupies one derived count, regardless of burst length.
        // It is flushed by the writer or immediately before any ACK/cancellation.
        let mut wakes: Vec<_> = self
            .waiting
            .values()
            .filter(|(ric, _, _)| *ric <= self.table.insert_count())
            .map(|(_, _, waker)| waker.clone())
            .collect();
        wakes.extend(self.take_feedback_waker());
        Ok(wakes)
    }

    fn finish(&mut self, id: u64) {
        if let Some((_, bytes, _)) = self.waiting.remove(&id) {
            self.blocked_bytes -= bytes;
        }
    }

    pub(crate) fn cancel(&mut self, ids: Vec<u64>) -> Result<Vec<Waker>> {
        if ids.iter().any(|id| *id > VARINT_MAX) {
            return Err(H3ErrorCode::InternalError
                .connection("cancelled stream ID exceeds the QUIC variable-integer range"));
        }
        if self.table.max_capacity() != 0 && !ids.is_empty() {
            self.send_feedback(
                ids.iter()
                    .copied()
                    .map(DecoderInstruction::StreamCancellation)
                    .collect(),
            )?;
        }
        let mut wakes = Vec::new();
        wakes.extend(self.take_feedback_waker());
        for id in ids {
            self.decoding_stream.remove(&id);
            if let Some((_, bytes, waker)) = self.waiting.remove(&id) {
                self.blocked_bytes -= bytes;
                wakes.push(waker);
            }
        }
        Ok(wakes)
    }

    pub(crate) fn take_waiters(&mut self) -> Vec<Waker> {
        self.waiting
            .drain()
            .map(|(_, (_, _, waker))| waker)
            .chain(self.feedback_waker.take())
            .collect()
    }

    fn can_acknowledge(&self, required_insert_count: u64) -> bool {
        let progress = usize::from(self.table.insert_count() != self.reported_insert_count);
        required_insert_count == 0 || self.feedback.len() + progress < MAX_PENDING_ACKS
    }

    fn send_feedback(&mut self, instructions: Batch) -> Result<()> {
        let count = self.table.insert_count();
        let progress = usize::from(count != self.reported_insert_count);
        // Keep one slot for progress drained by take_feedback. ACK production
        // stops earlier, leaving bounded space for synchronous cancellation.
        if instructions.len()
            > (MAX_PENDING_FEEDBACK - 1).saturating_sub(self.feedback.len() + progress)
        {
            return Err(H3ErrorCode::ExcessiveLoad
                .connection("unsent QPACK cancellation feedback exceeds the memory limit"));
        }
        if progress != 0 {
            self.feedback
                .push_back(DecoderInstruction::InsertCountIncrement(
                    count - self.reported_insert_count,
                ));
            self.reported_insert_count = count;
        }
        self.feedback.extend(instructions);
        Ok(())
    }

    pub(super) fn take_feedback_waker(&mut self) -> Option<Waker> {
        if self.feedback.is_empty() && self.table.insert_count() == self.reported_insert_count {
            return None;
        }
        self.feedback_waker.take()
    }

    pub(super) fn poll_feedback(&mut self, cx: &mut Context<'_>) -> Poll<(Batch, Vec<Waker>)> {
        let (batch, wakes) = self.take_feedback();
        if batch.is_empty() {
            self.feedback_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready((batch, wakes))
    }

    pub(crate) fn take_feedback(&mut self) -> (Batch, Vec<Waker>) {
        let mut instructions: Batch = self.feedback.drain(..).collect();
        let count = self.table.insert_count();
        if count != self.reported_insert_count {
            instructions.push(DecoderInstruction::InsertCountIncrement(
                count - self.reported_insert_count,
            ));
            self.reported_insert_count = count;
        }
        let wakes = if instructions.is_empty() {
            Vec::new()
        } else {
            self.waiting
                .values()
                .map(|(_, _, waker)| waker.clone())
                .collect()
        };
        (instructions, wakes)
    }

    fn decode_fields<T>(
        &self,
        prefix: FieldSectionPrefix,
        mut input: &[u8],
        parse: impl FnOnce(&mut dyn Iterator<Item = Field>) -> T,
    ) -> Result<T> {
        let mut required_insert_count = 0;
        let mut decoded_size = 0usize;
        let mut next = || -> Result<Option<Field>> {
            if input.is_empty() {
                return Ok(None);
            }
            let (rest, line) = be_field_line(input).map_err(H3Error::connection)?;
            if let Some(absolute) = line.dynamic_index(prefix).map_err(H3Error::connection)? {
                required_insert_count = required_insert_count.max(absolute + 1);
            }
            let field = line
                .resolve(prefix, &self.table)
                .map_err(H3Error::connection)?;
            // Use HTTP/3 field-section accounting (name + value + 32 per field) to bound
            // both decompressed strings and field count, including repeated table indices.
            decoded_size = decoded_size
                .checked_add(field.name.len())
                .and_then(|size| size.checked_add(field.value.len()))
                .and_then(|size| size.checked_add(32))
                .filter(|&size| size as u64 <= self.max_field_section_size)
                .ok_or_else(|| {
                    H3ErrorCode::ExcessiveLoad
                        .stream("decoded field section exceeds the advertised size limit")
                })?;
            input = rest;
            Ok(Some(field))
        };

        let mut error = None;
        let mut fields = std::iter::from_fn(|| match next() {
            Ok(field) => field,
            Err(cause) => {
                error = Some(cause);
                None
            }
        }).fuse();
        let parsed = parse(&mut fields);
        // HTTP may reject a field early. QPACK must still validate the rest before any ACK.
        fields.for_each(drop);
        if let Some(error) = error {
            return Err(error);
        }
        if required_insert_count != prefix.required_insert_count {
            return Err(H3ErrorCode::QpackDecompressionFailed
                .connection("Required Insert Count does not match the largest dynamic reference"));
        }
        Ok(parsed)
    }
}
