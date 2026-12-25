#[test]
fn submit_wakes_only_the_latest_waiter_once() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Wake, Waker},
    };

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let first = Arc::new(Count::default());
    let second = Arc::new(Count::default());
    let ready = crate::ArcHead::new(());
    let mut waiting = std::pin::pin!(ready.clone());
    for counter in [&first, &second] {
        let waker = Waker::from(counter.clone());
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    ready.submit();
    ready.submit();
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(second.0.load(Ordering::Relaxed), 1);
    assert!(
        waiting
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}

#[tokio::test]
async fn header_outcome_is_stable_after_submission_or_error() {
    let ready = crate::ArcHead::new(());
    let error = crate::H3ErrorCode::RequestCancelled.stream("cancelled");
    ready.error(error.clone());
    ready.submit();
    assert_eq!(ready.await, Err(error.clone()));

    let sent = crate::ArcHead::new("initial");
    sent.map_inplace(|parts| *parts = "submitted");
    let mut waiting = sent.clone();
    assert!(futures::poll!(&mut waiting).is_pending());
    sent.submit();
    waiting.await.unwrap();
    sent.error(error);
    sent.map_inplace(|parts| *parts = "late");
    assert_eq!(sent.map(|parts| *parts).unwrap(), "submitted");
    sent.await.unwrap();
}
