use std::sync::{Arc, Mutex};

use bytes::Bytes;
use qbase::varint::VARINT_MAX;

use crate::{
    H3ErrorCode,
    qpack::{
        Field, Settings,
        codec::instruction::{DecoderInstruction, EncoderInstruction},
        encoder::{Batch, Encoder},
    },
    unit::borrow_fields,
};

fn field(name: &'static [u8], value: &'static [u8], never_index: bool) -> Field {
    Field {
        name: Bytes::from_static(name),
        value: Bytes::from_static(value),
        never_index,
    }
}

fn configured(capacity: u64, blocked_streams: u64) -> (Encoder, Arc<Mutex<Vec<Batch>>>) {
    let batches = Arc::new(Mutex::new(Vec::new()));
    let captured = batches.clone();
    let mut encoder = Encoder::new(Settings::default()).unwrap();
    encoder.on_instruction(move |batch| {
        captured.lock().unwrap().push(batch);
        Ok(())
    });
    encoder
        .configure(
            Settings {
                max_table_capacity: capacity,
                blocked_streams,
            },
            4096,
        )
        .unwrap();
    (encoder, batches)
}

#[test]
fn configured_capacity_respects_local_and_peer_limits() {
    let local_capacity = if cfg!(target_os = "espidf") {
        4 * 1024
    } else {
        64 * 1024
    };
    for peer_capacity in [0, 128, local_capacity, local_capacity + 1, VARINT_MAX] {
        let (_, batches) = configured(peer_capacity, 1);
        let capacity = peer_capacity.min(local_capacity);
        let expected = if capacity == 0 {
            vec![]
        } else {
            vec![vec![EncoderInstruction::SetDynamicTableCapacity(capacity)]]
        };
        assert_eq!(*batches.lock().unwrap(), expected);
    }
}

#[test]
fn capped_capacity_preserves_peer_required_insert_count_range() {
    let peer_capacity = 128 * 1024;
    let (mut encoder, _) = configured(peer_capacity, 1);
    encoder.on_instruction(|_| Ok(()));
    // Reach the wrap boundary that a 64 KiB local table maximum would use.
    let insert_count = 2 * (64 * 1024 / 32);
    let mut wire = Bytes::new();
    for count in 1..=insert_count {
        wire = encoder
            .encode(
                0,
                borrow_fields(&[Field {
                    name: Bytes::from_static(b"x-limit"),
                    value: Bytes::from(count.to_string()),
                    never_index: false,
                }]),
            )
            .unwrap();
        encoder.record_insert_written();
        encoder
            .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
            .unwrap();
    }
    let (lines, prefix) =
        crate::qpack::codec::field::be_field_section_prefix(&wire, peer_capacity, insert_count)
            .unwrap();
    assert_eq!(prefix.required_insert_count, insert_count);
    assert_eq!(lines, &[0x10]); // Post-Base index 0 immediately follows the multi-byte prefix.
}

#[test]
fn dynamic_encoding_queues_each_instruction_form_and_accepts_feedback() {
    let (mut encoder, batches) = configured(256, 4);
    let first = encoder
        .encode(
            0,
            borrow_fields(&[
                field(b":method", b"GET", false),
                field(b"content-type", b"custom", false),
                field(b"x-one", b"1", false),
                field(b"authorization", b"secret", false),
            ]),
        )
        .unwrap();
    assert!(!first.is_empty());
    let queued = batches.lock().unwrap();
    assert!(matches!(
        queued[0].as_slice(),
        [EncoderInstruction::SetDynamicTableCapacity(256)]
    ));
    assert!(queued.iter().flatten().any(|instruction| matches!(
        instruction,
        EncoderInstruction::InsertWithNameReference {
            static_table: true,
            ..
        }
    )));
    assert!(queued.iter().flatten().any(|instruction| matches!(
        instruction,
        EncoderInstruction::InsertWithLiteralName { .. }
    )));
    drop(queued);

    encoder.record_insert_written();
    encoder.record_insert_written();
    encoder
        .on_decoder_instruction(DecoderInstruction::InsertCountIncrement(2))
        .unwrap();
    encoder
        .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
        .unwrap();

    encoder
        .encode(
            4,
            borrow_fields(&[field(b"x-one", b"1", false), field(b"x-one", b"2", false)]),
        )
        .unwrap();
    assert!(batches.lock().unwrap().iter().flatten().any(|instruction| {
        matches!(
            instruction,
            EncoderInstruction::InsertWithNameReference {
                static_table: false,
                ..
            }
        )
    }));
    encoder
        .on_decoder_instruction(DecoderInstruction::StreamCancellation(4))
        .unwrap();
}

#[test]
fn encoder_limits_feedback_and_callback_failures_are_transactional() {
    assert_eq!(
        Encoder::new(Settings {
            max_table_capacity: 0,
            blocked_streams: VARINT_MAX + 1,
        })
        .err()
        .unwrap()
        .code,
        H3ErrorCode::SettingsError
    );
    assert_eq!(
        Encoder::new(Settings {
            max_table_capacity: VARINT_MAX + 1,
            blocked_streams: 0,
        })
        .err()
        .unwrap()
        .code,
        H3ErrorCode::SettingsError
    );

    let (mut encoder, batches) = configured(64, 1);
    assert_eq!(
        encoder.encode(VARINT_MAX + 1, || []).unwrap_err().code,
        H3ErrorCode::InternalError
    );
    encoder
        .configure(
            Settings {
                max_table_capacity: 64,
                blocked_streams: 1,
            },
            34,
        )
        .unwrap();
    let before = batches.lock().unwrap().len();
    assert_eq!(
        encoder
            .encode(0, borrow_fields(&[field(b"a", b"b", false), field(b"c", b"d", false)]))
            .unwrap_err()
            .code,
        H3ErrorCode::ExcessiveLoad
    );
    // The first field fit, but the second failed. A retry must still insert the first field.
    assert_eq!(batches.lock().unwrap().len(), before);
    encoder.encode(0, borrow_fields(&[field(b"a", b"b", false)])).unwrap();
    assert_eq!(batches.lock().unwrap().len(), before + 1);
    assert_eq!(
        encoder
            .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(99))
            .unwrap_err()
            .code,
        H3ErrorCode::QpackDecoderStreamError
    );
    for instruction in [
        DecoderInstruction::InsertCountIncrement(0),
        DecoderInstruction::InsertCountIncrement(1),
        DecoderInstruction::StreamCancellation(VARINT_MAX + 1),
    ] {
        assert_eq!(
            encoder
                .on_decoder_instruction(instruction)
                .unwrap_err()
                .code,
            H3ErrorCode::QpackDecoderStreamError
        );
    }

    let (mut fallback, _) = configured(128, 1);
    fallback
        .on_instruction(|_| Err(H3ErrorCode::ExcessiveLoad.connection("full instruction queue")));
    let fields = [
        field(b"x-fallback", b"first", false),
        field(b"x-fallback", b"second", true),
        field(b"authorization", b"secret", false),
    ];
    let mut literal = Encoder::new(Settings::default()).unwrap();
    let expected = literal.encode(0, borrow_fields(&fields)).unwrap();
    assert_eq!(fallback.encode(0, borrow_fields(&fields)).unwrap(), expected);

    fallback.on_instruction(|_| {
        Err(H3ErrorCode::ClosedCriticalStream.connection("closed instruction queue"))
    });
    assert_eq!(
        fallback
            .encode(4, borrow_fields(&[field(b"x-closed", b"value", false)]))
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    );
}

#[test]
fn blocked_references_prevent_limit_reduction_and_eviction() {
    let (mut encoder, batches) = configured(70, 1);
    encoder.encode(0, borrow_fields(&[field(b"aa", b"11", false)])).unwrap();
    assert_eq!(
        encoder
            .configure(
                Settings {
                    max_table_capacity: 70,
                    blocked_streams: 0,
                },
                4096,
            )
            .unwrap_err()
            .code,
        H3ErrorCode::SettingsError
    );

    let before = batches.lock().unwrap().len();
    assert!(
        !encoder
            .encode(4, borrow_fields(&[field(b"bb", b"22", false)]))
            .unwrap()
            .is_empty()
    );
    assert_eq!(batches.lock().unwrap().len(), before);
}

#[test]
fn default_callback_oversized_wire_and_early_acknowledgment_fail_cleanly() {
    let mut unregistered = Encoder::new(Settings::default()).unwrap();
    assert_eq!(
        unregistered
            .configure(
                Settings {
                    max_table_capacity: 64,
                    blocked_streams: 1,
                },
                u64::MAX,
            )
            .unwrap_err()
            .code,
        H3ErrorCode::InternalError
    );

    let mut literal = Encoder::new(Settings::default()).unwrap();
    literal.configure(Settings::default(), u64::MAX).unwrap();
    assert_eq!(
        literal
            .encode(
                0,
                borrow_fields(&[Field {
                    name: Bytes::from_static(b"x"),
                    value: Bytes::from(vec![b'a'; crate::frame::MAX_BUFFERED_FRAME_PAYLOAD]),
                    never_index: false,
                }]),
            )
            .unwrap_err()
            .code,
        H3ErrorCode::ExcessiveLoad
    );

    let (mut encoder, _) = configured(128, 1);
    encoder
        .encode(0, borrow_fields(&[field(b"x-ack", b"value", false)]))
        .unwrap();
    assert_eq!(
        encoder
            .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
            .unwrap_err()
            .code,
        H3ErrorCode::QpackDecoderStreamError
    );
    encoder.record_insert_written();
    encoder
        .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
        .unwrap();
    assert_eq!(
        encoder
            .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
            .unwrap_err()
            .code,
        H3ErrorCode::QpackDecoderStreamError
    );
}

#[test]
fn acknowledged_entries_can_be_evicted_and_dynamic_names_can_be_reused() {
    let (mut encoder, batches) = configured(72, 1);
    encoder.encode(0, borrow_fields(&[field(b"aa", b"11", false)])).unwrap();
    encoder.record_insert_written();
    encoder
        .on_decoder_instruction(DecoderInstruction::InsertCountIncrement(1))
        .unwrap();
    encoder
        .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
        .unwrap();
    encoder.encode(4, borrow_fields(&[field(b"aa", b"22", false)])).unwrap();
    assert!(batches.lock().unwrap().iter().flatten().any(|instruction| {
        matches!(
            instruction,
            EncoderInstruction::InsertWithNameReference {
                static_table: false,
                ..
            }
        )
    }));
}

#[test]
fn oversized_value_reuses_an_existing_dynamic_name_without_inserting() {
    let (mut encoder, _) = configured(72, 1);
    encoder.encode(0, borrow_fields(&[field(b"aa", b"11", false)])).unwrap();
    let wire = encoder
        .encode(
            0,
            borrow_fields(&[Field {
                name: Bytes::from_static(b"aa"),
                value: Bytes::from(vec![b'x'; 80]),
                never_index: false,
            }]),
        )
        .unwrap();
    assert!(!wire.is_empty());
}
