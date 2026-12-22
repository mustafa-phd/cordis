use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;

use cordis_http::body::RequestBody;
use cordis_http::config::{HttpHeaders, RedirectMode};
use cordis_http::error::HttpErrorCode;
use cordis_http::events::FetchInit;
use cordis_http::transport::{
    HttpTransport, LruClientCache, MAX_WORKERS, MIN_WORKERS, NtexHttpTransport, PinnedClientKey,
};
use url::Url;

#[test]
fn worker_pool_clamps_counts_and_closes_cleanly() {
    let t0 = NtexHttpTransport::with_workers(0);
    assert_eq!(t0.worker_count(), MIN_WORKERS);
    t0.close();
    assert_eq!(t0.thread_count(), 0);

    let t4 = NtexHttpTransport::with_workers(4);
    assert_eq!(t4.worker_count(), 4);
    // Round-robin counter advances O(1) mod workers.len().
    let mut seen = Vec::new();
    for _ in 0..8 {
        seen.push(t4.next_worker_slot());
    }
    assert_eq!(seen, vec![0, 1, 2, 3, 0, 1, 2, 3]);
    t4.close();
    assert_eq!(t4.thread_count(), 0);
    // Idempotent close
    t4.close();

    let tmax = NtexHttpTransport::with_workers(64);
    assert_eq!(tmax.worker_count(), MAX_WORKERS);
    tmax.close();
    assert_eq!(tmax.thread_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn close_async_is_idempotent_and_empties_threads() {
    let transport = NtexHttpTransport::with_workers(2);
    assert_eq!(transport.thread_count(), 2);

    transport.close_async().await;
    assert_eq!(transport.thread_count(), 0);
    assert!(transport.is_closed());

    // Second close_async and subsequent Drop are O(1) no-ops.
    transport.close_async().await;
    assert_eq!(transport.thread_count(), 0);
    drop(transport);
}

#[tokio::test]
async fn fetch_after_close_returns_network_error_without_panicking() {
    let transport = NtexHttpTransport::with_workers(2);
    transport.close();
    let err = transport
        .fetch(
            Url::parse("http://127.0.0.1:1/closed").unwrap(),
            FetchInit {
                method: "GET".to_owned(),
                headers: HttpHeaders::new(),
                body: RequestBody::Empty,
                keep_alive: None,
                redirect: RedirectMode::Manual,
                max_redirects: None,
                connect_timeout: None,
                headers_timeout: None,
                body_timeout: None,
                signal: None,
                proxy: None,
                pinned_addrs: None,
                block_private_ips: false,
                allow_loopback: false,
                tls: None,
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
}

#[test]
fn pinned_client_key_normalizes_host_and_canonicalizes_addrs() {
    let (a1, a2, v6): (SocketAddr, SocketAddr, SocketAddr) = (
        "127.0.0.1:8080".parse().unwrap(),
        "127.0.0.1:9090".parse().unwrap(),
        "[::1]:8443".parse().unwrap(),
    );
    let k1 = PinnedClientKey::new("Example.COM", 443, &[a2, a1, a2], true, false, None);
    let k2 = PinnedClientKey::new("example.com", 443, &[a1, a2], true, false, None);
    assert_eq!(
        (&k1, k1.host(), k1.addrs(), k1.connect_timeout_ms()),
        (&k2, "example.com", &[a1, a2][..], None)
    );
    assert_eq!(
        PinnedClientKey::new("[::1]", 8443, &[v6], false, false, Some(500)),
        PinnedClientKey::new("::1", 8443, &[v6], false, false, Some(500))
    );
    // Strict isolation across port, IP set, block_private_ips, allow_loopback, and connect_timeout_ms
    for other in [
        PinnedClientKey::new("example.com", 80, &[a1, a2], true, false, None),
        PinnedClientKey::new("example.com", 443, &[a1], true, false, None),
        PinnedClientKey::new("example.com", 443, &[a1, a2], false, false, None),
        PinnedClientKey::new("example.com", 443, &[a1, a2], true, true, None),
        PinnedClientKey::new("example.com", 443, &[a1, a2], true, false, Some(500)),
    ] {
        assert_ne!(k1, other);
    }
}

#[test]
fn lru_pinned_client_pool_evicts_lru_and_drops_cleanly() {
    struct DropTrack(u32, Rc<RefCell<Vec<u32>>>);
    impl Drop for DropTrack {
        fn drop(&mut self) {
            self.1.borrow_mut().push(self.0);
        }
    }

    let dropped = Rc::new(RefCell::new(Vec::new()));
    let key = |host, port| {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        PinnedClientKey::new(host, 80, &[addr], false, false, None)
    };
    let mut pool: LruClientCache<PinnedClientKey, Rc<DropTrack>> = LruClientCache::with_capacity(2);
    let mut evicted = Vec::new();
    let get = |pool: &mut LruClientCache<PinnedClientKey, Rc<DropTrack>>,
               evicted: &mut Vec<u32>,
               k: PinnedClientKey,
               id| {
        pool.get_or_insert_with(
            k,
            |_| Ok::<_, ()>(Rc::new(DropTrack(id, Rc::clone(&dropped)))),
            |v| evicted.push(v.0),
        )
        .unwrap()
        .0
    };

    assert!(pool.is_empty());
    let (k1, k2, k3, k4) = (
        key("a.example", 1001),
        key("b.example", 1002),
        key("c.example", 1003),
        key("d.example", 1004),
    );
    assert_eq!(get(&mut pool, &mut evicted, k1.clone(), 1), 1);
    assert_eq!(get(&mut pool, &mut evicted, k2, 2), 2);
    // Touch k1 (cache hit) so k2 becomes LRU.
    assert_eq!(get(&mut pool, &mut evicted, k1, 99), 1);
    assert_eq!(pool.len(), 2);
    assert!(dropped.borrow().is_empty());

    // Inserting k3 evicts k2 (LRU) and drops it immediately; k4 then evicts k1.
    assert_eq!(get(&mut pool, &mut evicted, k3.clone(), 3), 3);
    assert_eq!(
        (evicted.as_slice(), dropped.borrow().as_slice()),
        (&[2][..], &[2][..])
    );
    assert_eq!(get(&mut pool, &mut evicted, k4, 4), 4);
    assert_eq!(
        (evicted.as_slice(), dropped.borrow().as_slice()),
        (&[2, 1][..], &[2, 1][..])
    );

    // Drain returns remaining entries in LRU-to-MRU order (3, then 4).
    let remaining = pool.drain_all();
    assert!(pool.is_empty());
    assert_eq!(
        remaining.iter().map(|v| v.0).collect::<Vec<_>>(),
        vec![3, 4]
    );
    drop(remaining);
    assert_eq!(*dropped.borrow(), vec![2, 1, 3, 4]);

    // Zero-capacity pool never caches entries.
    let mut zero_pool: LruClientCache<PinnedClientKey, u32> = LruClientCache::with_capacity(0);
    let mut next_id = 0u32;
    let mut next = || {
        next_id += 1;
        Ok::<_, ()>(next_id)
    };
    let a = zero_pool
        .get_or_insert_with(k3.clone(), |_| next(), |_| {})
        .unwrap();
    let b = zero_pool
        .get_or_insert_with(k3, |_| next(), |_| {})
        .unwrap();
    assert_eq!((a, b), (1, 2));
    assert!(zero_pool.is_empty());
}
