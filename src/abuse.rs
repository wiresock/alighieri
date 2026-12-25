//! Per-client abuse controls.
//!
//! The server owns one shared `AbuseControls` instance. It admits or rejects
//! newly accepted client sockets, records authentication failures, and exposes
//! a byte-accounting hook used by relay code.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::config::{RateLimit, RateLimits};
use crate::throttle::TokenBucket;

/// How many admissions may pass between sweeps of expired client entries.
/// Pruning scans the whole client map, so doing it on every accepted
/// connection makes the accept path O(tracked clients); expired entries are
/// harmless in the meantime because windows reset on access.
const PRUNE_EVERY_N_ADMISSIONS: u64 = 64;

/// Soft cap on tracked client states. Without it, a spray from many distinct
/// source IPs would grow the map (and the O(n) prune scan that runs under the
/// global lock) unbounded. A new client at the cap evicts an idle entry to make
/// room (see [`evict_idle_clients`]). Only *idle* states are evicted, so the map
/// can still exceed the cap by the number of concurrently active clients — but
/// that is bounded by `maxconnections`, so the map stays bounded overall (near
/// 10 MB at ~150 bytes per entry, plus the active set).
const MAX_TRACKED_CLIENTS: usize = 65_536;

#[derive(Debug)]
pub struct AbuseControls {
    config: RwLock<RateLimits>,
    clients: Mutex<HashMap<IpAddr, Arc<Mutex<ClientState>>>>,
    admissions: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    ConnectionRate,
    AuthFailureRate,
    ConcurrentConnections,
}

impl DenialReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DenialReason::ConnectionRate => "connection rate limit exceeded",
            DenialReason::AuthFailureRate => "auth failure rate limit exceeded",
            DenialReason::ConcurrentConnections => "concurrent connection limit exceeded",
        }
    }
}

#[derive(Debug)]
pub struct ClientPermit {
    controls: Arc<AbuseControls>,
    state: Arc<Mutex<ClientState>>,
    bandwidth: Option<Arc<Mutex<TokenBucket>>>,
}

impl AbuseControls {
    pub fn new(config: RateLimits) -> Arc<Self> {
        Arc::new(Self {
            config: RwLock::new(config),
            clients: Mutex::new(HashMap::new()),
            admissions: AtomicU64::new(0),
        })
    }

    pub fn update_config(&self, config: RateLimits) {
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config.clone();
        // Apply a new `byterate` rate to live per-client buckets immediately so a
        // client's ongoing flows pick up the change at once (the bucket is shared
        // with its connections), rather than only when it next reconnects — which
        // is when `admit` would otherwise reconcile. Snapshot the states under a
        // brief lock, then retune each without holding the global `clients` lock
        // across every bucket update.
        let now = Instant::now();
        let states: Vec<Arc<Mutex<ClientState>>> = {
            let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            clients.values().cloned().collect()
        };
        for state in states {
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            reconcile_bandwidth(&mut state, &config, now);
        }
    }

    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<ClientPermit, DenialReason> {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        // Read the config *after* taking the clients lock. We hold this lock
        // across the bandwidth reconcile below, and `update_config` retunes live
        // buckets only after taking the same lock — so a reload that lands while
        // we are admitting is forced to apply its (newer) rate after ours, never
        // letting a stale snapshot revert it. (No deadlock: `update_config`
        // releases the config write lock before it takes the clients lock.)
        let config = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let now = Instant::now();
        let state = checkout_state(&self.admissions, &mut clients, ip, &config, now);
        // Hold the global `clients` lock until the permit is built: it keeps the
        // freshly checked-out state in the map (so a concurrent prune/eviction
        // cannot drop it) until `active_connections` is incremented below.
        let mut state_guard = state.lock().unwrap_or_else(|e| e.into_inner());

        if is_limit_exceeded(
            &mut state_guard.auth_failures,
            config.auth_failure_rate.as_ref(),
            now,
        ) {
            return Err(DenialReason::AuthFailureRate);
        }
        // Check the concurrent-connection limit before the connection-rate
        // window so a connection rejected for concurrency does not also consume
        // rate budget (it was never admitted).
        if let Some(limit) = config.concurrent_connections {
            if state_guard.active_connections >= limit {
                return Err(DenialReason::ConcurrentConnections);
            }
        }
        if increment_window(
            &mut state_guard.connections,
            config.connection_rate.as_ref(),
            now,
        ) {
            return Err(DenialReason::ConnectionRate);
        }

        state_guard.active_connections += 1;
        // Reconcile the bandwidth bucket with the current config so a reload that
        // arrived since this client was last admitted takes effect for it now.
        // (Reloads also retune every live bucket eagerly; see `update_config`.)
        reconcile_bandwidth(&mut state_guard, &config, now);
        let bandwidth = state_guard.bandwidth.clone();
        drop(state_guard);
        Ok(ClientPermit {
            controls: self.clone(),
            state,
            bandwidth,
        })
    }

    /// Reserves one credential check for `ip` against the auth-failure limit.
    ///
    /// Admission alone cannot enforce that limit: a client that opens many
    /// connections *before* failing on any of them is admitted on all of them,
    /// and would then get one guess per connection however low the limit is. So
    /// each check is reserved here first. A client may have at most as many
    /// checks in flight as it has failures left in the window; further checks
    /// wait their turn rather than fail, so a burst of connections with
    /// *correct* credentials is only queued. The caller settles the reservation
    /// with [`AuthAttempt::failed`] or [`AuthAttempt::succeeded`].
    ///
    /// Without a configured limit this never waits. The bound on expensive work
    /// is separate, see [`AuthAttempt::worker_permit`]: a check answered from
    /// the credential cache needs a reservation but no worker.
    ///
    /// The caller bounds the wait (the handshake timeout).
    pub async fn begin_auth_attempt(
        self: &Arc<Self>,
        ip: IpAddr,
    ) -> Result<AuthAttempt, DenialReason> {
        loop {
            let settled = {
                let config = self
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let state = checkout_state(&self.admissions, &mut clients, ip, &config, now);
                drop(clients);
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let mut allowed = u64::MAX;
                if let Some(limit) = config.auth_failure_rate.as_ref() {
                    reset_if_expired(&mut guard.auth_failures, limit, now);
                    let remaining = limit.limit.saturating_sub(guard.auth_failures.count);
                    if remaining == 0 {
                        // Not taking a slot: hand any wake-up we consumed on to
                        // the next waiter, which will reach this verdict too.
                        guard.auth_settled.notify_one();
                        return Err(DenialReason::AuthFailureRate);
                    }
                    allowed = remaining;
                }
                if guard.pending_auth < allowed {
                    guard.pending_auth += 1;
                    drop(guard);
                    return Ok(AuthAttempt {
                        controls: self.clone(),
                        state,
                        settled: false,
                    });
                }
                guard.auth_settled.clone()
            };
            // Every settlement calls `notify_one`, which stores a permit when no
            // waiter is registered yet, so a settlement that lands between the
            // unlock above and this await is not lost.
            settled.notified().await;
        }
    }

    pub fn record_auth_failure(&self, ip: IpAddr) {
        let config = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let state = checkout_state(&self.admissions, &mut clients, ip, &config, now);
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = increment_window(
            &mut state.auth_failures,
            config.auth_failure_rate.as_ref(),
            now,
        );
    }

    fn release(&self, state: &Mutex<ClientState>) {
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        state.active_connections = state.active_connections.saturating_sub(1);
    }
}

/// One reserved credential check; see [`AbuseControls::begin_auth_attempt`].
///
/// Dropping it unsettled (the connection failed or was cancelled before a
/// verdict) releases the reservation without recording a failure.
#[derive(Debug)]
pub struct AuthAttempt {
    controls: Arc<AbuseControls>,
    state: Arc<Mutex<ClientState>>,
    settled: bool,
}

impl AuthAttempt {
    /// Waits, first come first served, until this client may occupy one more
    /// worker of `pool`, and takes it. The per-client maximum is below the size
    /// of the pool, so that a flood of bogus logins from one client always
    /// leaves workers free for everyone else's.
    ///
    /// The permit belongs to the work, not to this attempt: a password hash
    /// cannot be interrupted, so after a timeout it keeps its worker and must
    /// keep the permit as well. Otherwise the client could occupy one worker
    /// after another with checks that all time out.
    ///
    /// The caller bounds the wait (the handshake timeout).
    pub async fn worker_permit(&self, pool: WorkerPool) -> OwnedSemaphorePermit {
        let workers = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .auth_workers
            .of(pool);
        workers
            .acquire_owned()
            .await
            .expect("the per-client auth worker semaphore is never closed")
    }

    /// The credentials were rejected: release the reservation and record the
    /// failure.
    pub fn failed(mut self) {
        self.settled = true;
        let config = self
            .controls
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.pending_auth = state.pending_auth.saturating_sub(1);
        let _ = increment_window(
            &mut state.auth_failures,
            config.auth_failure_rate.as_ref(),
            Instant::now(),
        );
        state.auth_settled.notify_one();
    }

    /// The credentials were accepted: release the reservation.
    pub fn succeeded(self) {
        // `Drop` releases it.
    }
}

impl Drop for AuthAttempt {
    fn drop(&mut self) {
        if !self.settled {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.pending_auth = state.pending_auth.saturating_sub(1);
            state.auth_settled.notify_one();
        }
    }
}

/// The workers a credential check runs on; one pool per backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerPool {
    /// Userlist password hashing.
    Password,
    /// `auth.command` processes.
    Command,
}

impl WorkerPool {
    const fn max_per_client(self) -> usize {
        match self {
            WorkerPool::Password => crate::auth::MAX_PASSWORD_VERIFICATIONS_PER_CLIENT,
            WorkerPool::Command => crate::auth::MAX_AUTH_COMMANDS_PER_CLIENT,
        }
    }
}

/// The credential workers one client occupies, counted per pool. Around a
/// reload that switches the backend, connections using either one coexist, so
/// neither count may replace the other. Created on first use: most tracked
/// clients never need a worker.
#[derive(Debug, Default)]
struct AuthWorkers {
    password: Option<Arc<Semaphore>>,
    command: Option<Arc<Semaphore>>,
}

impl AuthWorkers {
    fn of(&mut self, pool: WorkerPool) -> Arc<Semaphore> {
        let workers = match pool {
            WorkerPool::Password => &mut self.password,
            WorkerPool::Command => &mut self.command,
        };
        workers
            .get_or_insert_with(|| Arc::new(Semaphore::new(pool.max_per_client())))
            .clone()
    }

    fn is_idle(&self) -> bool {
        [
            (&self.password, WorkerPool::Password),
            (&self.command, WorkerPool::Command),
        ]
        .into_iter()
        .all(|(workers, pool)| {
            workers
                .as_ref()
                .is_none_or(|workers| workers.available_permits() == pool.max_per_client())
        })
    }
}

impl ClientPermit {
    /// The shared per-client token bucket (when `byterate` is configured), used
    /// to throttle this client's relays. All of one client's connections share
    /// it, so the limit is an aggregate over both directions of every flow.
    pub fn throttle_bucket(&self) -> Option<Arc<Mutex<TokenBucket>>> {
        self.bandwidth.clone()
    }
}

impl Drop for ClientPermit {
    fn drop(&mut self) {
        self.controls.release(&self.state);
    }
}

#[derive(Debug)]
struct ClientState {
    connections: Window,
    auth_failures: Window,
    /// Shared per-client bandwidth bucket; `None` until `byterate` applies.
    bandwidth: Option<Arc<Mutex<TokenBucket>>>,
    active_connections: usize,
    /// Credential checks reserved but not yet settled; see
    /// [`AbuseControls::begin_auth_attempt`].
    pending_auth: u64,
    /// Signalled each time a reserved check settles, to wake one waiter.
    auth_settled: Arc<Notify>,
    /// See [`AuthAttempt::worker_permit`].
    auth_workers: AuthWorkers,
}

impl ClientState {
    fn new(now: Instant) -> Self {
        Self {
            connections: Window::new(now),
            auth_failures: Window::new(now),
            bandwidth: None,
            active_connections: 0,
            pending_auth: 0,
            auth_settled: Arc::new(Notify::new()),
            auth_workers: AuthWorkers::default(),
        }
    }
}

#[derive(Debug)]
struct Window {
    started: Instant,
    count: u64,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            count: 0,
        }
    }
}

fn reset_if_expired(window: &mut Window, limit: &RateLimit, now: Instant) {
    if now.duration_since(window.started) >= limit.window {
        window.started = now;
        window.count = 0;
    }
}

fn is_limit_exceeded(window: &mut Window, limit: Option<&RateLimit>, now: Instant) -> bool {
    let Some(limit) = limit else {
        return false;
    };
    reset_if_expired(window, limit, now);
    window.count >= limit.limit
}

fn increment_window(window: &mut Window, limit: Option<&RateLimit>, now: Instant) -> bool {
    let Some(limit) = limit else {
        return false;
    };
    reset_if_expired(window, limit, now);
    window.count = window.count.saturating_add(1);
    window.count > limit.limit
}

/// Reconciles a client's shared bandwidth bucket with the current `byterate`
/// config: create it when newly enabled, drop it when disabled, or re-tune the
/// existing shared bucket in place when the rate changed.
///
/// Only the in-place retune reaches the client's *ongoing* flows: they hold a
/// clone of the same `Arc<Mutex<TokenBucket>>`, so mutating it is visible to
/// them at once. Create/drop only change the tracked state, so enabling or
/// disabling `byterate` takes effect on the client's next connection — an
/// in-flight flow keeps the bucket (or lack of one) it was admitted with.
///
/// Called when admitting a connection and, on reload, for every live client.
fn reconcile_bandwidth(state: &mut ClientState, config: &RateLimits, now: Instant) {
    match (&config.byte_rate, &state.bandwidth) {
        (Some(limit), None) => {
            state.bandwidth = TokenBucket::from_rate_window(limit.limit, limit.window, now)
                .map(|b| Arc::new(Mutex::new(b)));
        }
        (Some(limit), Some(bucket)) => {
            bucket
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_rate_window(limit.limit, limit.window, now);
        }
        (None, Some(_)) => state.bandwidth = None,
        (None, None) => {}
    }
}

/// Looks up or creates the per-client state for `ip` under the already-held
/// `clients` lock, running the amortized prune and — at the cap — evicting an
/// idle entry, so the map and its prune scan stay bounded. Shared by `admit`
/// and `record_auth_failure`.
fn checkout_state(
    admissions: &AtomicU64,
    clients: &mut HashMap<IpAddr, Arc<Mutex<ClientState>>>,
    ip: IpAddr,
    config: &RateLimits,
    now: Instant,
) -> Arc<Mutex<ClientState>> {
    let due = admissions
        .fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(PRUNE_EVERY_N_ADMISSIONS);
    // Prune only on the amortized schedule. At the cap, `clients.len() >= cap`
    // holds on every new-IP connection, so forcing a full O(n) prune there would
    // run it on *every* connection instead of every Nth — worse than the
    // unbounded version. The eviction below already keeps the map bounded.
    if due {
        prune_expired_clients(clients, config, now);
    }
    // A brand-new client at the cap: evict an idle entry to make room so a spray
    // from many distinct source IPs cannot grow the map without bound. With
    // `target = cap - 1` only one victim is needed, so this stops at the first
    // idle (non-active) entry rather than scanning the whole map.
    if clients.len() >= MAX_TRACKED_CLIENTS && !clients.contains_key(&ip) {
        evict_idle_clients(clients, MAX_TRACKED_CLIENTS - 1);
    }
    clients
        .entry(ip)
        .or_insert_with(|| Arc::new(Mutex::new(ClientState::new(now))))
        .clone()
}

fn prune_expired_clients(
    clients: &mut HashMap<IpAddr, Arc<Mutex<ClientState>>>,
    config: &RateLimits,
    now: Instant,
) {
    clients.retain(|_, state| match state.try_lock() {
        Ok(state) => !state.is_expired(config, now),
        Err(_) => true,
    });
}

/// Evicts idle client states (no active connections, no credential check still
/// running) until the map holds at most `target` entries. Active states are
/// never evicted — a live `ClientPermit` references them for connection
/// accounting, and dropping one would split a client's concurrent-connection
/// count across two states. Likewise a password hash can outlive its
/// connection, and forgetting it would let the client start one too many. Best-effort: if too
/// few states are idle the map may briefly exceed `target` (bounded by the live
/// connection count), and evicting an idle debt-owing state yields its
/// burst-evasion protection to the hard memory bound.
fn evict_idle_clients(clients: &mut HashMap<IpAddr, Arc<Mutex<ClientState>>>, target: usize) {
    if clients.len() <= target {
        return;
    }
    let excess = clients.len() - target;
    let victims: Vec<IpAddr> = clients
        .iter()
        // A state we cannot lock is in active use, so treat it as not idle.
        .filter(|(_, state)| {
            state.try_lock().is_ok_and(|g| {
                g.active_connections == 0 && g.pending_auth == 0 && g.auth_workers.is_idle()
            })
        })
        .take(excess)
        .map(|(ip, _)| *ip)
        .collect();
    for ip in victims {
        clients.remove(&ip);
    }
}

impl ClientState {
    fn is_expired(&self, config: &RateLimits, now: Instant) -> bool {
        // Keep the state alive while its bandwidth bucket still owes throttled
        // bytes (is not full), so a client cannot shed accumulated debt — and
        // regain a fresh burst — by briefly disconnecting and reconnecting. Once
        // the bucket has refilled, the client has earned that burst and pruning
        // (which only resets it to full anyway) is safe.
        self.active_connections == 0
            && self.pending_auth == 0
            && self.auth_workers.is_idle()
            && window_is_prunable(&self.connections, config.connection_rate.as_ref(), now)
            && window_is_prunable(&self.auth_failures, config.auth_failure_rate.as_ref(), now)
            && self.bandwidth.as_ref().is_none_or(|b| {
                // Best-effort: the prune sweep holds the global clients lock, so
                // never block it on a bucket a relay may be using. A bucket we
                // cannot lock is in active use, hence not prunable.
                b.try_lock().is_ok_and(|mut g| g.is_full(now))
            })
    }
}

fn window_is_prunable(window: &Window, limit: Option<&RateLimit>, now: Instant) -> bool {
    let Some(limit) = limit else {
        return true;
    };
    window.count == 0 || now.duration_since(window.started) >= limit.window
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    #[test]
    fn enforces_connection_rate() {
        let controls = AbuseControls::new(RateLimits {
            connection_rate: Some(RateLimit {
                limit: 1,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });

        let _permit = controls.admit(ip()).unwrap();
        let err = controls.admit(ip()).unwrap_err();
        assert_eq!(err, DenialReason::ConnectionRate);
    }

    #[test]
    fn releases_concurrent_connection_permit_on_drop() {
        let controls = AbuseControls::new(RateLimits {
            concurrent_connections: Some(1),
            ..RateLimits::default()
        });

        let permit = controls.admit(ip()).unwrap();
        assert_eq!(
            controls.admit(ip()).unwrap_err(),
            DenialReason::ConcurrentConnections
        );
        drop(permit);
        assert!(controls.admit(ip()).is_ok());
    }

    fn auth_limit(limit: u64) -> Arc<AbuseControls> {
        AbuseControls::new(RateLimits {
            auth_failure_rate: Some(RateLimit {
                limit,
                window: Duration::from_secs(300),
            }),
            ..RateLimits::default()
        })
    }

    #[tokio::test]
    async fn parallel_connections_cannot_overshoot_the_auth_failure_limit() {
        // Many connections admitted up front must not each get a guess: with a
        // limit of 3, only 3 wrong guesses are ever evaluated.
        let controls = auth_limit(3);
        let permits: Vec<_> = (0..40).map(|_| controls.admit(ip()).unwrap()).collect();

        let mut evaluated = 0;
        let mut rejected = 0;
        for _ in &permits {
            match controls.begin_auth_attempt(ip()).await {
                Ok(attempt) => {
                    evaluated += 1;
                    attempt.failed();
                }
                Err(reason) => {
                    assert_eq!(reason, DenialReason::AuthFailureRate);
                    rejected += 1;
                }
            }
        }
        assert_eq!((evaluated, rejected), (3, 37));
    }

    #[tokio::test]
    async fn concurrent_checks_wait_instead_of_overshooting_or_failing() {
        // With 2 failures left, a third concurrent check waits. Correct
        // credentials on the first two free the slots and let it through.
        let controls = auth_limit(2);
        let _permit = controls.admit(ip()).unwrap();
        let first = controls.begin_auth_attempt(ip()).await.unwrap();
        let second = controls.begin_auth_attempt(ip()).await.unwrap();

        let waiting = tokio::spawn({
            let controls = controls.clone();
            async move { controls.begin_auth_attempt(ip()).await }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished(), "third check must wait for a slot");

        first.succeeded();
        let third = waiting
            .await
            .unwrap()
            .expect("a freed slot admits the waiter");
        second.succeeded();
        third.succeeded();
    }

    #[tokio::test]
    async fn waiting_checks_are_rejected_once_the_limit_is_reached() {
        // Two checks in flight, two more waiting. Both in-flight ones fail, so
        // the limit is reached and every waiter is turned away unevaluated.
        let controls = auth_limit(2);
        let _permit = controls.admit(ip()).unwrap();
        let first = controls.begin_auth_attempt(ip()).await.unwrap();
        let second = controls.begin_auth_attempt(ip()).await.unwrap();
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let controls = controls.clone();
                tokio::spawn(async move { controls.begin_auth_attempt(ip()).await })
            })
            .collect();
        tokio::task::yield_now().await;

        first.failed();
        second.failed();
        for waiter in waiters {
            let outcome = tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("a waiter must not be left hanging")
                .unwrap();
            assert_eq!(outcome.unwrap_err(), DenialReason::AuthFailureRate);
        }
    }

    #[tokio::test]
    async fn abandoned_check_releases_its_slot_without_counting_as_a_failure() {
        let controls = auth_limit(1);
        let _permit = controls.admit(ip()).unwrap();
        let abandoned = controls.begin_auth_attempt(ip()).await.unwrap();
        drop(abandoned); // connection dropped before a verdict
        let next = controls.begin_auth_attempt(ip()).await.unwrap();
        next.succeeded();
    }

    #[tokio::test]
    async fn work_that_outlives_a_timed_out_check_keeps_its_worker() {
        // A hash still running after its check timed out occupies a worker, so
        // it must keep counting against the client that started it — even once
        // every connection of that client is gone and its state is swept, and
        // even if the client uses the other backend's pool in between.
        let controls = AbuseControls::new(RateLimits::default());
        let permit = controls.admit(ip()).unwrap();
        let mut running = Vec::new();
        for _ in 0..WorkerPool::Password.max_per_client() {
            let attempt = controls.begin_auth_attempt(ip()).await.unwrap();
            running.push(attempt.worker_permit(WorkerPool::Password).await);
            attempt.failed();
        }
        drop(permit);

        // Force both ways a client's state can be dropped.
        {
            let mut clients = controls.clients.lock().unwrap();
            let config = controls.config.read().unwrap().clone();
            prune_expired_clients(&mut clients, &config, Instant::now());
            evict_idle_clients(&mut clients, 0);
            assert!(clients.contains_key(&ip()), "the running hashes pin it");
        }

        let _permit = controls.admit(ip()).unwrap();
        let next = controls.begin_auth_attempt(ip()).await.unwrap();
        assert!(
            poll_once(Box::pin(next.worker_permit(WorkerPool::Command)))
                .await
                .is_some(),
            "the other backend's pool is counted on its own"
        );
        let mut waiting = Box::pin(next.worker_permit(WorkerPool::Password));
        assert!(
            poll_once(waiting.as_mut()).await.is_none(),
            "the running hashes still count"
        );
        running.pop();
        drop(waiting.await);
    }

    #[test]
    fn one_client_never_fills_a_worker_pool() {
        assert_eq!(WorkerPool::Password.max_per_client(), 3);
        assert_eq!(WorkerPool::Command.max_per_client(), 16);
    }

    /// Polls `future` once, returning its output if it was ready.
    async fn poll_once<F: std::future::Future + Unpin>(mut future: F) -> Option<F::Output> {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match std::pin::Pin::new(&mut future).poll(cx) {
                std::task::Poll::Ready(output) => Some(output),
                std::task::Poll::Pending => None,
            })
        })
        .await
    }

    #[tokio::test]
    async fn busy_workers_hold_up_neither_reservations_nor_other_clients() {
        let controls = AbuseControls::new(RateLimits::default());
        let _permit = controls.admit(ip()).unwrap();
        let mut held = Vec::new();
        for _ in 0..WorkerPool::Password.max_per_client() {
            let attempt = controls.begin_auth_attempt(ip()).await.unwrap();
            let worker = attempt.worker_permit(WorkerPool::Password).await;
            held.push((attempt, worker));
        }

        // Another check from the same client is still reserved at once — it may
        // be answered from the cache — and only then waits for a worker.
        let attempt = poll_once(Box::pin(controls.begin_auth_attempt(ip())))
            .await
            .expect("a reservation without a limit must not wait")
            .unwrap();
        let mut waiting = Box::pin(attempt.worker_permit(WorkerPool::Password));
        assert!(poll_once(waiting.as_mut()).await.is_none());

        // Another client has workers of its own.
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let _other_permit = controls.admit(other).unwrap();
        let other_attempt = controls.begin_auth_attempt(other).await.unwrap();
        assert!(
            poll_once(Box::pin(other_attempt.worker_permit(WorkerPool::Password)))
                .await
                .is_some()
        );

        held.pop();
        drop(waiting.await);
    }

    #[test]
    fn auth_failures_block_later_connections() {
        let controls = AbuseControls::new(RateLimits {
            auth_failure_rate: Some(RateLimit {
                limit: 1,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });

        controls.record_auth_failure(ip());
        assert_eq!(
            controls.admit(ip()).unwrap_err(),
            DenialReason::AuthFailureRate
        );
    }

    #[test]
    fn byte_rate_yields_a_shared_per_client_bucket() {
        let controls = AbuseControls::new(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 4,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });

        // Two connections from the same client share one bandwidth bucket.
        let a = controls.admit(ip()).unwrap();
        let b = controls.admit(ip()).unwrap();
        let bucket_a = a.throttle_bucket().expect("byterate yields a bucket");
        let bucket_b = b.throttle_bucket().expect("byterate yields a bucket");
        assert!(Arc::ptr_eq(&bucket_a, &bucket_b));
    }

    #[test]
    fn no_byte_rate_yields_no_bucket() {
        let controls = AbuseControls::new(RateLimits::default());
        let permit = controls.admit(ip()).unwrap();
        assert!(permit.throttle_bucket().is_none());
    }

    #[test]
    fn reload_retunes_existing_bucket_in_place() {
        let controls = AbuseControls::new(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 1000,
                window: Duration::from_secs(1),
            }),
            ..RateLimits::default()
        });
        let first = controls.admit(ip()).unwrap();
        let bucket = first.throttle_bucket().unwrap();

        // Reload with a different rate, then re-admit the same client.
        controls.update_config(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 5000,
                window: Duration::from_secs(1),
            }),
            ..RateLimits::default()
        });
        let second = controls.admit(ip()).unwrap();

        // The bucket is re-tuned in place (the same instance), not recreated, so
        // the new rate applies to the client's ongoing flows immediately.
        assert!(Arc::ptr_eq(&bucket, &second.throttle_bucket().unwrap()));
    }

    #[test]
    fn reload_retunes_live_bucket_without_readmission() {
        // A reload must reach a client's *existing* flows even if the client does
        // not reconnect — `admit` is not the only thing that applies a new rate.
        let controls = AbuseControls::new(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 100,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });
        let permit = controls.admit(ip()).unwrap();
        let bucket = permit.throttle_bucket().unwrap();
        // A fresh bucket starts full (tokens == capacity).
        assert!(bucket.lock().unwrap().is_full(Instant::now()));

        // Reload to a far larger rate, but do NOT admit the client again.
        controls.update_config(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 1_000_000,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });

        // The live bucket was retuned at reload: its capacity grew well past the
        // ~100 tokens it carried, so it is no longer full. Without the eager
        // retune the capacity would still be 100 and the bucket would read full.
        assert!(!bucket.lock().unwrap().is_full(Instant::now()));
    }

    #[test]
    fn drained_bandwidth_state_survives_prune_until_refilled() {
        use crate::throttle::Throttle;
        // Only byterate is set, so nothing but the bandwidth bucket gates pruning.
        let controls = AbuseControls::new(RateLimits {
            byte_rate: Some(RateLimit {
                limit: 1000,
                window: Duration::from_secs(60),
            }),
            ..RateLimits::default()
        });
        let drained = "127.0.0.9".parse().unwrap();
        let permit = controls.admit(drained).unwrap();
        let bucket = permit.throttle_bucket().unwrap();
        // Spend the whole bucket, then go idle.
        assert!(Throttle::new().with_bucket(bucket).police(1000));
        drop(permit);

        // Drive enough admissions of another client to trigger a prune sweep.
        let other = ip();
        for _ in 0..PRUNE_EVERY_N_ADMISSIONS {
            drop(controls.admit(other).unwrap());
        }

        // The drained client still owes throttled bytes, so its state was kept —
        // it cannot reconnect into a fresh burst.
        assert!(controls.clients.lock().unwrap().contains_key(&drained));
    }

    #[test]
    fn prunes_expired_idle_client_states_on_amortized_sweep() {
        let controls = AbuseControls::new(RateLimits {
            connection_rate: Some(RateLimit {
                limit: u64::MAX,
                window: Duration::ZERO,
            }),
            ..RateLimits::default()
        });

        let first = "127.0.0.1".parse().unwrap();
        let second = "127.0.0.2".parse().unwrap();
        drop(controls.admit(first).unwrap());
        assert_eq!(controls.clients.lock().unwrap().len(), 1);

        // Pruning is amortized; admit until the next sweep fires and confirm
        // the expired idle entry is gone while the active one remains.
        for _ in 0..PRUNE_EVERY_N_ADMISSIONS {
            drop(controls.admit(second).unwrap());
        }
        let clients = controls.clients.lock().unwrap();
        assert_eq!(clients.len(), 1);
        assert!(clients.contains_key(&second));
    }

    #[test]
    fn evict_idle_clients_drops_idle_but_keeps_active() {
        let now = Instant::now();
        let mut clients: HashMap<IpAddr, Arc<Mutex<ClientState>>> = HashMap::new();
        for i in 0..5u8 {
            clients.insert(
                IpAddr::from([10, 0, 0, i]),
                Arc::new(Mutex::new(ClientState::new(now))),
            );
        }
        let active_ip = IpAddr::from([10, 0, 0, 100]);
        let active = Arc::new(Mutex::new(ClientState::new(now)));
        active.lock().unwrap().active_connections = 1;
        clients.insert(active_ip, active);
        assert_eq!(clients.len(), 6);

        // Evict down to two: idle states are dropped, the active one survives.
        evict_idle_clients(&mut clients, 2);
        assert_eq!(clients.len(), 2);
        assert!(
            clients.contains_key(&active_ip),
            "an active state must never be evicted"
        );
    }

    #[test]
    fn evict_idle_clients_never_drops_active_even_over_target() {
        let now = Instant::now();
        let mut clients: HashMap<IpAddr, Arc<Mutex<ClientState>>> = HashMap::new();
        for i in 0..3u8 {
            let state = Arc::new(Mutex::new(ClientState::new(now)));
            state.lock().unwrap().active_connections = 1;
            clients.insert(IpAddr::from([10, 0, 0, i]), state);
        }
        // Nothing is idle, so the map stays put even though it exceeds the target.
        evict_idle_clients(&mut clients, 1);
        assert_eq!(clients.len(), 3);
    }
}
