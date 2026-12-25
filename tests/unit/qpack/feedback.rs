use futures::FutureExt;
use tokio::io::AsyncReadExt;

use super::*;
use crate::qpack::{MAX_PENDING_INSTRUCTION, codec, decoder, encoder};

#[tokio::test]
async fn buffered_insert_burst_coalesces_before_feedback_storage() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let mut wire = Vec::new();
    wire.put_encoder_instruction(&EncoderInstruction::SetDynamicTableCapacity(4096))
        .unwrap();
    for n in 0..4097 {
        wire.put_encoder_instruction(&EncoderInstruction::InsertWithLiteralName {
            name: Bytes::from_static(b"x-burst"),
            value: Bytes::from(n.to_string()),
        })
        .unwrap();
    }
    assert_eq!(
        crate::control::Control::recv_and_deliver_encoder_stream(&mut wire.as_slice(), &qpack)
            .await
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    ); // Deliberate end of the test instruction input.
    let batch = qpack
        .with_state(|state| Ok(state.decoder.take_feedback().0))
        .unwrap();
    assert_eq!(batch, vec![DecoderInstruction::InsertCountIncrement(4097)]);
    assert!(
        qpack
            .with_state(|state| Ok(state.decoder.take_feedback().0))
            .unwrap()
            .is_empty()
    );
    assert!(qpack.error().is_none());
}

#[tokio::test]
async fn merged_counts_and_every_section_ack_are_accepted_by_the_real_encoder() {
    let local = Settings {
        max_table_capacity: 65536,
        blocked_streams: 2048,
    };
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let captured = emitted.clone();
    let mut encoder = encoder::Encoder::new(local).unwrap();
    encoder.on_instruction(move |batch| {
        captured.lock().unwrap().extend(batch);
        Ok(())
    });
    encoder.configure(local, 65536).unwrap();
    let mut sections = Vec::new();
    for n in 0..1025 {
        sections.push((
            n * 4,
            encoder
                .encode(
                    n * 4,
                    borrow_fields(&[Field {
                        name: Bytes::from_static(b"x-merge"),
                        value: Bytes::from(n.to_string()),
                        never_index: false,
                    }]),
                )
                .unwrap(),
        ));
    }
    let mut decoder = decoder::Decoder::new(local, 65536, 65536).unwrap();
    for instruction in std::mem::take(&mut *emitted.lock().unwrap()) {
        if !matches!(instruction, EncoderInstruction::SetDynamicTableCapacity(_)) {
            encoder.record_insert_written();
        }
        decoder.on_encoder_instruction(instruction).unwrap();
    }
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for (id, payload) in sections {
        let (offset, prefix) = decoder.begin_decode(id, &payload).unwrap();
        assert!(matches!(
            decoder.poll_registered_decode(&mut cx, id, prefix, &payload[offset..], |_| ()),
            Poll::Ready(Ok(_))
        ));
    }
    decoder.cancel(vec![5000]).unwrap();
    let batch = decoder.take_feedback().0;
    assert_eq!(
        batch.first(),
        Some(&DecoderInstruction::InsertCountIncrement(1025))
    );
    assert_eq!(batch.len(), 1027);
    for instruction in batch {
        encoder.on_decoder_instruction(instruction).unwrap();
    }
    // Exact progress reached all completed insertions; neither undercount nor overcount.
    assert_eq!(
        encoder
            .on_decoder_instruction(DecoderInstruction::InsertCountIncrement(1))
            .unwrap_err()
            .code,
        H3ErrorCode::QpackDecoderStreamError
    );
}

#[tokio::test]
async fn count_progress_stays_before_ack_even_with_interleaved_insertions() {
    let mut decoder = decoder::Decoder::new(
        Settings {
            max_table_capacity: 128,
            blocked_streams: 1,
        },
        1024,
        1024,
    )
    .unwrap();
    decoder
        .on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(128))
        .unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for n in 0..2 {
        decoder
            .on_encoder_instruction(EncoderInstruction::InsertWithLiteralName {
                name: Bytes::from_static(b"x"),
                value: Bytes::from(n.to_string()),
            })
            .unwrap();
        let mut payload = Vec::new();
        payload
            .put_field_section_prefix(
                &FieldSectionPrefix {
                    required_insert_count: n + 1,
                    base: 0,
                },
                128,
            )
            .unwrap();
        payload
            .put_field_line(&FieldLine::IndexedPostBase { index: n })
            .unwrap();
        let (offset, prefix) = decoder.begin_decode(n * 4, &payload).unwrap();
        assert!(matches!(
            decoder.poll_registered_decode(&mut cx, n * 4, prefix, &payload[offset..], |_| ()),
            Poll::Ready(Ok(_))
        ));
    }
    assert_eq!(
        decoder.take_feedback().0,
        vec![
            DecoderInstruction::InsertCountIncrement(1),
            DecoderInstruction::SectionAcknowledgment(0),
            DecoderInstruction::InsertCountIncrement(1),
            DecoderInstruction::SectionAcknowledgment(4),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn blocked_feedback_writer_backpressures_ack_burst_and_preserves_cancellations() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        qpack
            .with_state(|state| {
                state
                    .decoder
                    .on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(4096))?;
                state.decoder.on_encoder_instruction(
                    EncoderInstruction::InsertWithLiteralName {
                        name: Bytes::from_static(b"x"),
                        value: Bytes::from_static(b"value"),
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let mut payload = Vec::new();
        payload
            .put_field_section_prefix(
                &FieldSectionPrefix {
                    required_insert_count: 1,
                    base: 0,
                },
                4096,
            )
            .unwrap();
        payload
            .put_field_line(&FieldLine::IndexedPostBase { index: 0 })
            .unwrap();
        let payload = Bytes::from(payload);
        let (mut writer, mut reader) = tokio::io::duplex(16);
        let writing = {
            let qpack = qpack.clone();
            tokio::spawn(async move { qpack.write_decoder(&mut writer).await })
        };
        let complete = Arc::new(AtomicUsize::new(0));
        let mut decoding = {
            let qpack = qpack.clone();
            let complete = complete.clone();
            tokio::spawn(async move {
                for n in 0..10000 {
                    qpack.decode(n * 4, payload.clone(), |_| Ok(())).await?;
                    complete.store(n as usize + 1, Ordering::SeqCst);
                }
                Ok::<_, H3Error>(())
            })
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut decoding)
                .await
                .is_err()
        );
        assert!(complete.load(Ordering::SeqCst) < 10000);
        assert!(qpack.error().is_none());
        qpack
            .cancel_decode((0..512).map(|n| 1_000_000 + n * 4).collect())
            .unwrap();
        assert!(qpack.error().is_none());
        assert_eq!(
            reader.read_u8().await.unwrap(),
            StreamType::QpackDecoder as u8
        );
        let mut acks = 0;
        let mut cancellations = 0;
        let mut inserts = 0;
        while acks < 10000 || cancellations < 512 {
            match codec::instruction::be_decoder_instruction(&mut reader)
                .await
                .unwrap()
            {
                DecoderInstruction::InsertCountIncrement(n) => inserts += n,
                DecoderInstruction::SectionAcknowledgment(id) => {
                    assert_eq!(id, acks * 4);
                    acks += 1;
                }
                DecoderInstruction::StreamCancellation(id) => {
                    assert!(id >= 1_000_000);
                    cancellations += 1;
                }
            }
        }
        decoding.await.unwrap().unwrap();
        assert_eq!(inserts, 1);
        assert!(qpack.error().is_none());
        let ended = H3ErrorCode::NoError.connection("test complete");
        qpack.on_conn_error(ended.clone());
        assert_eq!(writing.await.unwrap().unwrap_err(), ended);
    })
    .await
    .unwrap();
}

#[test]
fn synchronous_cancellation_has_a_real_memory_limit() {
    let mut decoder = decoder::Decoder::new(
        Settings {
            max_table_capacity: 128,
            blocked_streams: 1,
        },
        1024,
        1024,
    )
    .unwrap();
    decoder
        .cancel(
            (0..decoder::MAX_PENDING_FEEDBACK - 1)
                .map(|n| n as u64 * 4)
                .collect(),
        )
        .unwrap();
    assert_eq!(
        decoder.cancel(vec![1_000_000]).unwrap_err().code,
        H3ErrorCode::ExcessiveLoad
    );
    assert_eq!(
        decoder.take_feedback().0.len(),
        decoder::MAX_PENDING_FEEDBACK - 1
    );
    decoder.cancel(vec![1_000_000]).unwrap();
}

#[test]
fn insertion_progress_remains_available_when_ack_storage_is_full() {
    let mut decoder = decoder::Decoder::new(
        Settings {
            max_table_capacity: 4096,
            blocked_streams: 0,
        },
        65536,
        65536,
    )
    .unwrap();
    decoder
        .on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(4096))
        .unwrap();
    decoder
        .on_encoder_instruction(EncoderInstruction::InsertWithLiteralName {
            name: Bytes::from_static(b"x"),
            value: Bytes::from_static(b"first"),
        })
        .unwrap();
    let mut payload = Vec::new();
    payload
        .put_field_section_prefix(
            &FieldSectionPrefix {
                required_insert_count: 1,
                base: 0,
            },
            4096,
        )
        .unwrap();
    payload
        .put_field_line(&FieldLine::IndexedPostBase { index: 0 })
        .unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let filled = decoder::MAX_PENDING_FEEDBACK / 2 - 1;
    for n in 0..filled {
        let (offset, prefix) = decoder.begin_decode(n as u64 * 4, &payload).unwrap();
        assert!(matches!(
            decoder.poll_registered_decode(&mut cx, n as u64 * 4, prefix, &payload[offset..], |_| ()),
            Poll::Ready(Ok(_))
        ));
    }
    let id = filled as u64 * 4;
    let (offset, prefix) = decoder.begin_decode(id, &payload).unwrap();
    // An ACK-space waiter is not a dynamically blocked stream, even when the
    // advertised dynamic-blocked limit is zero.
    assert!(
        decoder
            .poll_registered_decode(&mut cx, id, prefix, &payload[offset..], |_| panic!("no ACK space"))
            .is_pending()
    );
    decoder
        .on_encoder_instruction(EncoderInstruction::InsertWithLiteralName {
            name: Bytes::from_static(b"y"),
            value: Bytes::from_static(b"second"),
        })
        .unwrap();
    let (batch, wakes) = decoder.take_feedback();
    assert_eq!(
        batch.first(),
        Some(&DecoderInstruction::InsertCountIncrement(1))
    );
    assert_eq!(
        batch.last(),
        Some(&DecoderInstruction::InsertCountIncrement(1))
    );
    assert_eq!(wakes.len(), 1);
    assert!(matches!(
        decoder.poll_registered_decode(&mut cx, id, prefix, &payload[offset..], |_| ()),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(
        decoder.take_feedback().0,
        vec![DecoderInstruction::SectionAcknowledgment(id)]
    );
}

#[tokio::test(start_paused = true)]
async fn concurrent_ack_pressure_waits_and_recovers_without_failing_connection() {
    check_concurrent_feedback(32, decoder::MAX_PENDING_FEEDBACK / 32).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_ack_pressure_recovers_across_threads() {
    check_concurrent_feedback(32, decoder::MAX_PENDING_FEEDBACK / 32).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "large pressure workload; run explicitly with --ignored"]
async fn concurrent_ack_pressure_stress() {
    check_concurrent_feedback(1000, 100).await;
}

async fn check_concurrent_feedback(workers: usize, sections_per_worker: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        qpack
            .with_state(|state| {
                state
                    .decoder
                    .on_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(4096))?;
                state.decoder.on_encoder_instruction(
                    EncoderInstruction::InsertWithLiteralName {
                        name: Bytes::from_static(b"x"),
                        value: Bytes::from_static(b"value"),
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let mut payload = Vec::new();
        payload
            .put_field_section_prefix(
                &FieldSectionPrefix {
                    required_insert_count: 1,
                    base: 0,
                },
                4096,
            )
            .unwrap();
        payload
            .put_field_line(&FieldLine::IndexedPostBase { index: 0 })
            .unwrap();
        let payload = Bytes::from(payload);

        // Fill ACK storage before starting the writer, reserving cancellation space.
        let prefilled = decoder::MAX_PENDING_FEEDBACK / 2 - 1;
        for id in 0..prefilled {
            qpack
                .decode(id as u64 * 4, payload.clone(), |_| Ok(()))
                .now_or_never()
                .expect("initial ACKs must fit without a writer")
                .unwrap();
        }

        let total = prefilled + workers * sections_per_worker;
        let (blocked, mut pending) = tokio::sync::mpsc::channel(workers);
        let complete = Arc::new(AtomicUsize::new(0));
        let mut decoding = tokio::task::JoinSet::new();
        for worker in 0..workers {
            let qpack = qpack.clone();
            let payload = payload.clone();
            let complete = complete.clone();
            let blocked = blocked.clone();
            decoding.spawn(async move {
                let first_id = ((prefilled + worker * sections_per_worker) * 4) as u64;
                let first = qpack.decode(first_id, payload.clone(), |_| Ok(()));
                tokio::pin!(first);
                assert!(futures::poll!(&mut first).is_pending());
                blocked.send(()).await.unwrap();
                drop(blocked);
                first.await?;
                complete.fetch_add(1, Ordering::SeqCst);
                for sequence in 1..sections_per_worker {
                    let id = first_id + sequence as u64 * 4;
                    qpack.decode(id, payload.clone(), |_| Ok(())).await?;
                    complete.fetch_add(1, Ordering::SeqCst);
                }
                Ok::<_, H3Error>(())
            });
        }
        drop(blocked);
        // Every producer must actually block; elapsed time is not evidence of backpressure.
        for _ in 0..workers {
            pending
                .recv()
                .await
                .expect("producer stopped before blocking");
        }
        assert_eq!(complete.load(Ordering::SeqCst), 0);
        assert!(qpack.error().is_none());
        let cancellation_start = total as u64 * 4;
        let cancellation_count = decoder::MAX_PENDING_FEEDBACK / 4;
        qpack
            .cancel_decode(
                (0..cancellation_count)
                    .map(|n| cancellation_start + n as u64 * 4)
                    .collect(),
            )
            .unwrap();
        assert!(qpack.error().is_none());

        let (mut writer, mut reader) = tokio::io::duplex(1);
        let writing = {
            let qpack = qpack.clone();
            tokio::spawn(async move { qpack.write_decoder(&mut writer).await })
        };
        assert_eq!(
            reader.read_u8().await.unwrap(),
            StreamType::QpackDecoder as u8
        );
        let mut acks = std::collections::HashSet::new();
        let mut cancellations = std::collections::HashSet::new();
        let mut insert_count = 0;
        while acks.len() < total || cancellations.len() < cancellation_count {
            match codec::instruction::be_decoder_instruction(&mut reader)
                .await
                .unwrap()
            {
                DecoderInstruction::InsertCountIncrement(n) => insert_count += n,
                DecoderInstruction::SectionAcknowledgment(id) => {
                    assert!(id < total as u64 * 4 && id % 4 == 0);
                    assert!(acks.insert(id), "duplicate ACK {id}");
                }
                DecoderInstruction::StreamCancellation(id) => {
                    assert!(
                        (cancellation_start..cancellation_start + cancellation_count as u64 * 4)
                            .contains(&id)
                            && id % 4 == 0
                    );
                    assert!(cancellations.insert(id), "duplicate cancellation {id}");
                }
            }
        }
        while let Some(result) = decoding.join_next().await {
            result.unwrap().unwrap();
        }
        assert_eq!(
            complete.load(Ordering::SeqCst),
            workers * sections_per_worker
        );
        assert_eq!(insert_count, 1);
        assert!(qpack.error().is_none());
        let ended = H3ErrorCode::NoError.connection("test complete");
        qpack.on_conn_error(ended.clone());
        assert_eq!(writing.await.unwrap().unwrap_err(), ended);
    })
    .await
    .expect("QPACK feedback stopped making progress");
}

#[test]
fn cancellation_memory_exhaustion_returns_a_connection_error() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    qpack
        .cancel_decode(
            (0..decoder::MAX_PENDING_FEEDBACK - 1)
                .map(|n| n as u64 * 4)
                .collect(),
        )
        .unwrap();
    assert!(qpack.error().is_none());
    let failure = qpack.on_stream_error(
        2_000_000,
        H3ErrorCode::RequestCancelled.stream("peer reset"),
    );
    assert_eq!(failure.code, H3ErrorCode::ExcessiveLoad);
    assert!(failure.is_connection());
    assert!(qpack.error().is_none());
}

#[tokio::test(start_paused = true)]
async fn blocked_encoder_queue_falls_back_without_failure_and_resumes_dynamic_encoding() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(MAX_PENDING_INSTRUCTION);
        let full = Arc::new(AtomicUsize::new(0));
        let counted = full.clone();
        qpack.with_state(|state| {
            state.encoder.on_instruction(move |batch| match sender.try_send(batch) {
                Ok(()) => Ok(()),
                Err(error) => {
                    if matches!(error, tokio::sync::mpsc::error::TrySendError::Full(_)) {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(instruction_send_error(error))
                }
            });
            Ok(())
        }).unwrap();
        let peer_settings = Settings { max_table_capacity:4096, blocked_streams:32 };
        // Prior to SETTINGS, ordinary encoding cannot fill the instruction queue:
        // the dynamic table has zero capacity and no updates are generated.
        for n in 0..1000 {
            qpack.encode(1_000_000+n*4, borrow_fields(&[field(b"x-before-settings",b"value",false)])).unwrap();
        }
        assert_eq!(full.load(Ordering::SeqCst),0);
        qpack.configure(peer_settings,65536).unwrap();
        let mut peer=decoder::Decoder::new(peer_settings,65536,65536).unwrap();
        let mut dynamic=Vec::new();
        let mut cx=Context::from_waker(std::task::Waker::noop());
        for n in 0..100_000 {
            let expected=Field { name:Bytes::from_static(b"x-encoder-pressure"),value:Bytes::from(n.to_string()),never_index:false };
            let wire=qpack.encode(n*4,borrow_fields(std::array::from_ref(&expected))).unwrap();
            if n < (MAX_PENDING_INSTRUCTION-1) as u64 {
                dynamic.push((n*4,wire,expected));
            } else {
                // No writer has run. Every overflowed attempt must roll back its
                // table update and emit a self-contained literal field section.
                let (offset,prefix)=peer.begin_decode(n*4,&wire).unwrap();
                assert_eq!(prefix.required_insert_count,0);
                let Poll::Ready(Ok(true))=peer.poll_registered_decode(&mut cx, n*4,prefix,&wire[offset..], |fields| fields.eq([expected])) else { panic!("literal fallback blocked or failed"); };
            }
        }
        assert_eq!(full.load(Ordering::SeqCst),100_000-(MAX_PENDING_INSTRUCTION-1));
        assert!(qpack.error().is_none());
        assert!(peer.take_feedback().0.is_empty());
        let (mut writer,mut reader)=tokio::io::duplex(1);
        let writing={
            let qpack=qpack.clone();
            tokio::spawn(async move { qpack.write_encoder(receiver,&mut writer).await })
        };
        assert_eq!(reader.read_u8().await.unwrap(),StreamType::QpackEncoder as u8);
        for _ in 0..MAX_PENDING_INSTRUCTION {
            let instruction=codec::instruction::be_encoder_instruction(&mut reader).await.unwrap();
            peer.on_encoder_instruction(instruction).unwrap();
        }
        for (id,wire,expected) in dynamic {
            let (offset,prefix)=peer.begin_decode(id,&wire).unwrap();
            let Poll::Ready(Ok(true))=peer.poll_registered_decode(&mut cx, id,prefix,&wire[offset..], |fields| fields.eq([expected])) else { panic!("queued dynamic section failed"); };
        }
        for instruction in peer.take_feedback().0 {
            qpack.with_state(|state|state.encoder.on_decoder_instruction(instruction)).unwrap();
        }
        // Once the writer catches up, dynamic compression must remain usable.
        let expected=field(b"x-after-pressure",b"resumed",false);
        let wire=qpack.encode(400_000,borrow_fields(std::array::from_ref(&expected))).unwrap();
        let instruction=codec::instruction::be_encoder_instruction(&mut reader).await.unwrap();
        peer.on_encoder_instruction(instruction).unwrap();
        let (offset,prefix)=peer.begin_decode(400_000,&wire).unwrap();
        assert!(prefix.required_insert_count>0);
        let Poll::Ready(Ok(true))=peer.poll_registered_decode(&mut cx, 400_000,prefix,&wire[offset..], |fields| fields.eq([expected])) else { panic!("dynamic compression did not resume"); };
        for instruction in peer.take_feedback().0 {
            qpack.with_state(|state|state.encoder.on_decoder_instruction(instruction)).unwrap();
        }
        assert!(qpack.error().is_none());
        println!("encoder queue blocked: 100000 encodings succeeded, {} literal fallbacks; actual one-byte writer drained updates and dynamic encoding resumed",full.load(Ordering::SeqCst));
        let ended=H3ErrorCode::NoError.connection("test complete");
        qpack.on_conn_error(ended.clone());
        assert_eq!(writing.await.unwrap().unwrap_err(),ended);
    }).await.unwrap();
}
