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
    let ready = crate::ArcHeadReady::default();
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
async fn header_outcome_is_stable_after_first_publication() {
    let ready = crate::ArcHeadReady::default();
    let error = crate::H3ErrorCode::RequestCancelled.stream("cancelled");
    ready.error(error.clone());
    ready.submit();
    assert_eq!(ready.await, Err(error.clone()));

    let sent = crate::ArcHeadReady::default();
    sent.submit();
    sent.clone().await.unwrap();
    sent.error(error);
    sent.await.unwrap();
}
