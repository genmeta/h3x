use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{ArcWndBuf, H3Error, H3ErrorCode};

#[test]
fn error_callback_observes_the_first_error_once() {
    let window = ArcWndBuf::new(1);
    let calls = Arc::new(AtomicUsize::new(0));
    window.on_error({
        let calls = calls.clone();
        move |error| {
            assert_eq!(error.code, H3ErrorCode::RequestCancelled);
            calls.fetch_add(1, Ordering::SeqCst);
        }
    });
    window.cancel(H3ErrorCode::RequestCancelled.into());
    window.cancel(H3ErrorCode::InternalError.into());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn callback_registered_after_failure_runs_immediately() {
    let window = ArcWndBuf::new(1);
    window.cancel(H3ErrorCode::RequestCancelled.into());
    let calls = Arc::new(AtomicUsize::new(0));
    window.on_error({
        let calls = calls.clone();
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropping_window_clones_does_not_change_io_or_terminal_state() {
    use tokio::io::AsyncWriteExt;
    let mut window = ArcWndBuf::new(1);
    drop(window.clone());
    window.write_bytes(Bytes::from_static(b"a")).await.unwrap();
    window.shutdown().await.unwrap();
    drop(window.clone());
    assert_eq!(window.read_chunk(1).await.unwrap(), "a");
    assert!(window.read_chunk(1).await.unwrap().is_empty());

    let failed = ArcWndBuf::new(1);
    failed.error(H3ErrorCode::MessageError.stream("invalid message"));
    drop(failed.clone());
    assert_eq!(
        H3Error::from_stream_io(failed.read_chunk(1).await.unwrap_err()).code,
        H3ErrorCode::MessageError
    );
}

#[tokio::test]
async fn owned_bytes_are_shared_and_backpressure_subsequent_writes() {
    use tokio::io::AsyncWriteExt;
    let initial = Bytes::from(vec![42; 4]);
    let address = initial.as_ptr();
    let window = ArcWndBuf::new(4);
    window.write_bytes(initial).await.unwrap();
    let mut writer = window.clone();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut writer)
            .poll_write(&mut cx, b"tail")
            .is_pending()
    );
    let prefix = window.read_chunk(2).await.unwrap();
    assert_eq!(prefix.as_ptr(), address);
    assert_eq!(prefix.as_ref(), &[42; 2]);
    writer.write_all(b"xy").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(window.read_chunk(4).await.unwrap().as_ref(), &[42; 2]);
    assert_eq!(window.read_chunk(4).await.unwrap(), "xy");
    assert!(window.read_chunk(4).await.unwrap().is_empty());
}

#[tokio::test]
async fn mixed_writes_preserve_order_across_chunk_and_async_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut window = ArcWndBuf::new(6);
    window.write_all(b"ab").await.unwrap();
    window.write_bytes(Bytes::from_static(b"cd")).await.unwrap();
    window.write_all(b"ef").await.unwrap();

    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut window)
            .poll_write(&mut cx, b"gh")
            .is_pending()
    );
    assert_eq!(window.read_chunk(1).await.unwrap(), "a");
    assert!(matches!(
        Pin::new(&mut window).poll_write(&mut cx, b"gh"),
        Poll::Ready(Ok(1))
    ));

    let mut prefix = [0; 3];
    window.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"bcd");
    window.write_all(b"h").await.unwrap();
    window.shutdown().await.unwrap();

    let mut rest = Vec::new();
    window.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"efgh");
    assert!(window.read_chunk(1).await.unwrap().is_empty());
}

#[test]
fn buffered_fragments_stay_bounded_across_consumer_schedules() {
    for capacity in [1024, 4097] {
        for input_size in [2049, 256, 23, 1] {
            for read_sizes in [&[1][..], &[7, 1, 53], &[257, 19], &[capacity]] {
                for copy_read in [false, true] {
                    exercise_window(capacity, input_size, read_sizes, copy_read);
                }
            }
        }
    }
    for capacity in [1, 31] {
        exercise_window(capacity, 47, &[1, 63], false);
    }
}

fn exercise_window(capacity: usize, input_size: usize, read_sizes: &[usize], copy_read: bool) {
    let payload = Bytes::from(
        (0..capacity * 5 + 13)
            .map(|offset| {
                let word = (offset / 4) as u32;
                word.to_le_bytes()[offset % 4]
            })
            .collect::<Vec<_>>(),
    );
    let mut window = ArcWndBuf::new(capacity);
    let mut cx = Context::from_waker(Waker::noop());
    let mut written = 0;
    let mut read = 0;
    let mut pending = Bytes::new();
    let mut closed = false;
    let mut peak_fragments = 0;
    let mut output = vec![0; *read_sizes.iter().max().unwrap()];

    while read < payload.len() {
        while written < payload.len() {
            if pending.is_empty() {
                pending = payload.slice(written..(written + input_size).min(payload.len()));
            }
            let remaining = pending.len();
            let free = capacity - (written - read);
            if free == 0 {
                assert!(window.poll_write_bytes(&mut cx, &mut pending).is_pending());
                assert_eq!(pending, payload[written..written + remaining]);
                break;
            }

            let count = free.min(remaining);
            assert!(matches!(
                window.poll_write_bytes(&mut cx, &mut pending),
                Poll::Ready(Ok(actual)) if actual == count
            ));
            assert_eq!(pending.len(), remaining - count);
            written += count;
        }
        if written == payload.len() && !closed {
            assert!(matches!(
                Pin::new(&mut window).poll_shutdown(&mut cx),
                Poll::Ready(Ok(()))
            ));
            closed = true;
        }

        let state = window.window.lock().unwrap();
        let buffered = state.as_ref().unwrap();
        assert_eq!(buffered.len, written - read);
        assert!(buffered.len <= capacity);
        assert_eq!(
            buffered.chunks.iter().map(|chunk| chunk.len).sum::<usize>(),
            buffered.len
        );
        peak_fragments = peak_fragments.max(buffered.chunks.len());
        drop(state);

        for &limit in read_sizes {
            if read == written {
                break;
            }
            let count = if copy_read {
                let mut buf = ReadBuf::new(&mut output[..limit]);
                assert!(matches!(
                    Pin::new(&mut window).poll_read(&mut cx, &mut buf),
                    Poll::Ready(Ok(()))
                ));
                let count = buf.filled().len();
                assert_eq!(count, limit.min(written - read));
                assert_eq!(buf.filled(), &payload[read..read + count]);
                count
            } else {
                let Poll::Ready(Ok(chunk)) = window.poll_read_chunk(&mut cx, limit) else {
                    panic!("buffer has unread bytes");
                };
                assert!((1..=limit.min(written - read)).contains(&chunk.len()));
                assert_eq!(chunk, payload[read..read + chunk.len()]);
                chunk.len()
            };
            read += count;
        }
    }

    assert!(
        matches!(window.poll_read_chunk(&mut cx, 1), Poll::Ready(Ok(chunk)) if chunk.is_empty())
    );
    // A full window can straddle at most one more input boundary than
    // the number of whole inputs that fit in it.
    let max_fragments = capacity.div_ceil(input_size) + 1;
    assert!(
        peak_fragments <= max_fragments,
        "{peak_fragments} queued fragments (limit {max_fragments}) with {input_size}-byte inputs, read sizes {read_sizes:?}, copy read: {copy_read}"
    );
}

#[tokio::test]
async fn resumed_owned_write_shares_one_chunk_and_exposes_only_accepted_bytes() {
    use tokio::io::AsyncWriteExt;

    let mut window = ArcWndBuf::new(4);
    let backing = Bytes::from(vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let mut input = backing.clone();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        window.poll_write_bytes(&mut cx, &mut input),
        Poll::Ready(Ok(4))
    ));

    let first = window.read_chunk(2).await.unwrap();
    assert_eq!(first.as_ptr(), backing.as_ptr());
    assert_eq!(first, backing[..2]);
    assert!(matches!(
        window.poll_write_bytes(&mut cx, &mut input),
        Poll::Ready(Ok(2))
    ));

    let resumed = window.read_chunk(4).await.unwrap();
    assert_eq!(resumed.as_ptr(), backing[2..].as_ptr());
    assert_eq!(resumed, backing[2..6]);
    assert_eq!(input, backing[6..]);

    window
        .write_bytes(Bytes::from_static(b"new"))
        .await
        .unwrap();
    window.shutdown().await.unwrap();
    assert_eq!(window.read_chunk(4).await.unwrap(), "new");
    assert!(window.read_chunk(4).await.unwrap().is_empty());
}
