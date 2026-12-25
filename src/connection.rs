//! The per-client SOCKS5 state machine.
//!
//! Each accepted TCP connection is driven through:
//! 1. connection admission (`client` rules),
//! 2. method negotiation (RFC 1928 §3),
//! 3. optional username/password authentication (RFC 1929),
//! 4. request parsing and authorisation (`socks` rules),
//! 5. command execution (CONNECT relay or UDP associate).

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tracing::{debug, info, warn};

use crate::abuse::AbuseControls;
use crate::acl::{ClientContext, Scope, SocksContext, Verdict};
use crate::auth::{AuthOutcome, CommandAuth, UserDb};
use crate::client_stream::ClientStream;
use crate::config::{Config, Egress, Protocol, RateLimit, UdpAdvertise};
use crate::dns::DnsResolver;
use crate::errors::{Error, Result};
use crate::metrics::Metrics;
use crate::net::PortRange;
use crate::relay;
use crate::socks5::{self, Command, Method, Reply, Request, TargetAddr};
use crate::throttle::{Throttle, TokenBucket};
use crate::util::LogSafe;

/// A single client connection together with the shared server state it needs.
pub struct Connection {
    stream: ClientStream,
    peer: SocketAddr,
    local: SocketAddr,
    config: Arc<Config>,
    users: Arc<UserDb>,
    command_auth: Option<Arc<CommandAuth>>,
    metrics: Arc<Metrics>,
    abuse: Arc<AbuseControls>,
    dns_resolver: Arc<DnsResolver>,
    throttle_bucket: Option<Arc<Mutex<TokenBucket>>>,
    #[cfg(feature = "plugins")]
    plugins: Arc<crate::plugin::PluginHost>,
    #[cfg(all(windows, feature = "rdp"))]
    rdp: Option<Arc<crate::rdp::windows::client::RdpConnector>>,
}

pub struct ConnectionResources {
    pub config: Arc<Config>,
    pub users: Arc<UserDb>,
    pub command_auth: Option<Arc<CommandAuth>>,
    pub metrics: Arc<Metrics>,
    pub abuse: Arc<AbuseControls>,
    pub dns_resolver: Arc<DnsResolver>,
    pub throttle_bucket: Option<Arc<Mutex<TokenBucket>>>,
    /// The restart-only registry of active plugins (empty by default).
    #[cfg(feature = "plugins")]
    pub plugins: Arc<crate::plugin::PluginHost>,
    #[cfg(all(windows, feature = "rdp"))]
    pub rdp: Option<Arc<crate::rdp::windows::client::RdpConnector>>,
}

impl Connection {
    /// Creates a connection handler. `local` is the proxy's accepting address
    /// for this socket (used for `client` rule evaluation and as the UDP relay
    /// bind address).
    pub fn new(
        stream: ClientStream,
        peer: SocketAddr,
        local: SocketAddr,
        resources: ConnectionResources,
    ) -> Self {
        Connection {
            stream,
            peer,
            local,
            config: resources.config,
            users: resources.users,
            command_auth: resources.command_auth,
            metrics: resources.metrics,
            abuse: resources.abuse,
            dns_resolver: resources.dns_resolver,
            throttle_bucket: resources.throttle_bucket,
            #[cfg(feature = "plugins")]
            plugins: resources.plugins,
            #[cfg(all(windows, feature = "rdp"))]
            rdp: resources.rdp,
        }
    }

    /// Drives the connection to completion. Errors are returned for logging;
    /// the appropriate SOCKS5 reply (if any) has already been sent.
    pub async fn handle(mut self) -> Result<()> {
        // 1. Connection admission. Canonicalise IPv4-mapped IPv6 addresses (an
        // IPv4 client on a dual-stack `[::]` listener arrives as `::ffff:a.b.c.d`)
        // so `from:`/`to:` IPv4 CIDR rules match the real address rather than
        // being silently skipped.
        let client_ctx = ClientContext {
            client_ip: self.peer.ip().to_canonical(),
            client_port: self.peer.port(),
            proxy_ip: self.local.ip().to_canonical(),
            proxy_port: self.local.port(),
        };
        let client_decision = self.config.rules.evaluate_client_detail(&client_ctx);
        if client_decision.verdict != Verdict::Pass {
            self.metrics.client_denied(&client_decision);
            debug!(
                peer = %self.peer,
                rule_line = ?client_decision.source_line,
                rule_name = client_decision.rule_name.as_deref().unwrap_or(""),
                "connection denied by client rule"
            );
            return Err(Error::AccessDenied);
        }
        self.metrics.client_allowed(&client_decision);
        debug!(
            peer = %self.peer,
            rule_line = ?client_decision.source_line,
            rule_name = client_decision.rule_name.as_deref().unwrap_or(""),
            "connection allowed by client rule"
        );

        // 2. Method negotiation.
        let greeting = with_timeout(
            self.config.handshake_timeout,
            socks5::read_greeting(&mut self.stream),
        )
        .await?;
        let chosen = self
            .config
            .socks_methods
            .iter()
            .copied()
            .find(|m| greeting.methods.contains(&m.to_method()));

        let method = match chosen {
            Some(m) => m,
            None => {
                socks5::write_method_selection(&mut self.stream, Method::NoAcceptable).await?;
                self.metrics.auth_failed();
                self.record_auth_failure();
                debug!(peer = %self.peer, "no acceptable auth method");
                return Err(Error::AuthFailed);
            }
        };
        socks5::write_method_selection(&mut self.stream, method.to_method()).await?;

        // 3. Authentication (only for username/password).
        if method.to_method() == Method::UserPass {
            let creds = with_timeout(
                self.config.handshake_timeout,
                socks5::read_userpass(&mut self.stream),
            )
            .await?;
            // Reserve this check against the auth-failure limit before spending
            // any work on it. The limit is also checked at admission, but that
            // alone lets a client that opened many connections up front have one
            // guess evaluated on each of them. A client with too many checks
            // already in flight waits here for one to settle.
            let wait_deadline = tokio::time::Instant::now() + self.config.handshake_timeout;
            let attempt = match tokio::time::timeout_at(
                wait_deadline,
                self.abuse.begin_auth_attempt(self.peer.ip()),
            )
            .await
            {
                Ok(Ok(attempt)) => attempt,
                Ok(Err(reason)) => {
                    socks5::write_userpass_status(&mut self.stream, false).await?;
                    self.metrics.rate_limited();
                    warn!(peer = %self.peer, reason = reason.as_str(), "authentication attempt rejected by rate limit");
                    return Err(Error::AuthFailed);
                }
                Err(_) => {
                    // Never evaluated, so not an authentication failure.
                    socks5::write_userpass_status(&mut self.stream, false).await?;
                    debug!(peer = %self.peer, "timed out waiting behind this client's other authentication attempts");
                    return Err(Error::Timeout);
                }
            };
            // Recently verified credentials need no worker, so they do not wait
            // behind this client's other checks: users sharing one address must
            // not be held up by each other's slow or bogus logins.
            let cache_ttl = self.config.auth_cache_ttl;
            let (cached, max_workers) = match &self.command_auth {
                Some(cmd) => (
                    cmd.is_cached(&creds.username, &creds.password, cache_ttl),
                    crate::auth::MAX_AUTH_COMMANDS_PER_CLIENT,
                ),
                None => (
                    self.users
                        .is_cached(&creds.username, &creds.password, cache_ttl),
                    crate::auth::MAX_PASSWORD_VERIFICATIONS_PER_CLIENT,
                ),
            };
            // Verify against the external command hook when configured, otherwise
            // the userlist; both cache successful verifications. Each owns the
            // single deadline for its path: CommandAuth bounds its whole operation
            // (a concurrency-limited spawn, credential delivery and the wait) by
            // the handshake timeout, killing and reaping any overrun child out of
            // band, while the userlist path has no internal deadline and is
            // bounded here.
            let outcome = if cached {
                AuthOutcome::Allowed
            } else if let Ok(worker) =
                tokio::time::timeout_at(wait_deadline, attempt.worker_permit(max_workers)).await
            {
                match &self.command_auth {
                    Some(cmd) => {
                        let _worker = worker;
                        cmd.verify_async(
                            &creds.username,
                            &creds.password,
                            cache_ttl,
                            self.config.handshake_timeout,
                        )
                        .await
                    }
                    None => {
                        let verify = self.users.verify_async_holding(
                            &creds.username,
                            &creds.password,
                            cache_ttl,
                            worker,
                        );
                        match tokio::time::timeout(self.config.handshake_timeout, verify).await {
                            Ok(true) => AuthOutcome::Allowed,
                            Ok(false) => AuthOutcome::Denied,
                            Err(_) => AuthOutcome::TimedOut,
                        }
                    }
                }
            } else {
                // No worker came free in time. The cache was consulted, which
                // was a guess at the password, so this counts as a failure like
                // any other timeout; leaving it out would make such guesses
                // free of the auth-failure limit.
                AuthOutcome::TimedOut
            };
            match outcome {
                AuthOutcome::Allowed => {
                    attempt.succeeded();
                    socks5::write_userpass_status(&mut self.stream, true).await?;
                    debug!(peer = %self.peer, user = %LogSafe(&creds.username), "authenticated");
                }
                AuthOutcome::Denied => {
                    attempt.failed();
                    socks5::write_userpass_status(&mut self.stream, false).await?;
                    self.metrics.auth_failed();
                    warn!(peer = %self.peer, user = %LogSafe(&creds.username), "authentication failed");
                    return Err(Error::AuthFailed);
                }
                AuthOutcome::TimedOut => {
                    attempt.failed();
                    socks5::write_userpass_status(&mut self.stream, false).await?;
                    self.metrics.auth_failed();
                    warn!(peer = %self.peer, user = %LogSafe(&creds.username), "authentication timed out");
                    return Err(Error::Timeout);
                }
            }
        }

        // 4. Request.
        let request = match with_timeout(
            self.config.handshake_timeout,
            socks5::read_request(&mut self.stream),
        )
        .await
        {
            Ok(request) => request,
            Err(e) => {
                // An unknown ATYP or command is a request-level rejection
                // (RFC 1928 §6), before any egress is selected. Preserve the
                // existing silent close for other malformed, incomplete or
                // timed-out input.
                if matches!(&e, Error::CommandNotSupported)
                    || matches!(&e, Error::Io(io) if io.kind() == io::ErrorKind::Unsupported)
                {
                    socks5::write_reply(&mut self.stream, e.to_reply(), socks5::unspecified_v4())
                        .await?;
                }
                return Err(e);
            }
        };
        info!(
            peer = %self.peer,
            command = ?request.command,
            dest = %request.dest,
            "request received"
        );

        match request.command {
            Command::Connect => self.handle_connect(request, method).await,
            Command::UdpAssociate => self.handle_udp_associate(request, method).await,
            Command::Bind => {
                socks5::write_reply(
                    &mut self.stream,
                    Reply::CommandNotSupported,
                    socks5::unspecified_v4(),
                )
                .await?;
                Err(Error::CommandNotSupported)
            }
        }
    }

    /// Handles a TCP CONNECT request.
    async fn handle_connect(
        mut self,
        request: Request,
        method: crate::config::AuthKind,
    ) -> Result<()> {
        // Refuse before resolving when no rule could allow this request
        // whatever its name resolves to. Otherwise a client that may not
        // connect anywhere could still make the proxy (or, with RDP egress,
        // the remote agent) look names up, and tell from the reply code which
        // of them exist.
        if let TargetAddr::Domain(host, port) = &request.dest {
            if let Some(decision) = self.config.rules.connect_to_host_denied(
                self.peer.ip().to_canonical(),
                self.peer.port(),
                method,
                host,
                *port,
            ) {
                self.metrics.rule_hit(
                    Scope::Socks,
                    decision.verdict,
                    decision.source_line,
                    decision.rule_name.clone(),
                );
                self.metrics.socks_request_denied();
                socks5::write_reply(
                    &mut self.stream,
                    Reply::ConnectionNotAllowed,
                    socks5::unspecified_v4(),
                )
                .await?;
                info!(
                    peer = %self.peer,
                    dest = %request.dest,
                    rule_line = ?decision.source_line,
                    rule_name = decision.rule_name.as_deref().unwrap_or(""),
                    "connect denied by socks rules before resolution"
                );
                return Err(Error::AccessDenied);
            }
        }

        if self.config.egress == Egress::Rdp {
            #[cfg(all(windows, feature = "rdp"))]
            return self.handle_connect_rdp(request, method).await;

            #[cfg(not(all(windows, feature = "rdp")))]
            {
                socks5::write_reply(
                    &mut self.stream,
                    Reply::GeneralFailure,
                    socks5::unspecified_v4(),
                )
                .await?;
                return Err(Error::Config(
                    "RDP egress is unavailable in this build".into(),
                ));
            }
        }
        let targets = match self
            .dns_resolver
            .resolve_all(&request.dest, &self.config.dns)
            .await
        {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) => {
                socks5::write_reply(
                    &mut self.stream,
                    Reply::HostUnreachable,
                    socks5::unspecified_v4(),
                )
                .await?;
                warn!(peer = %self.peer, dest = %request.dest, "destination resolution returned no allowed addresses");
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "resolution returned no allowed addresses",
                )));
            }
            Err(e) => {
                socks5::write_reply(
                    &mut self.stream,
                    Reply::HostUnreachable,
                    socks5::unspecified_v4(),
                )
                .await?;
                warn!(peer = %self.peer, dest = %request.dest, error = %e, "destination resolution failed");
                return Err(Error::Io(e));
            }
        };

        // Hostname the client requested (for `to:` hostname rules), matched
        // before resolution. `None` for IP-literal requests.
        let req_host = match &request.dest {
            TargetAddr::Domain(host, _) => Some(host.as_str()),
            TargetAddr::Ip(_) => None,
        };

        let candidates = if self.config.dns.try_all {
            targets
        } else {
            targets.into_iter().take(1).collect()
        };

        let mut denied = 0usize;
        let mut last_error = None;
        let mut connected = None;
        for target in candidates {
            let decision = self.authorize_connect_target(req_host, target, method);
            self.metrics.rule_hit(
                Scope::Socks,
                decision.verdict,
                decision.source_line,
                decision.rule_name.clone(),
            );
            if decision.verdict != Verdict::Pass {
                denied += 1;
                info!(
                    peer = %self.peer,
                    dest = %target,
                    rule_line = ?decision.source_line,
                    rule_name = decision.rule_name.as_deref().unwrap_or(""),
                    "connect candidate denied by socks rule"
                );
                continue;
            }

            match connect_remote(target, self.config.external, self.config.connect_timeout).await {
                Ok(remote) => {
                    connected = Some((target, remote, decision));
                    break;
                }
                Err(e) => {
                    warn!(peer = %self.peer, dest = %target, error = %e, "connect failed");
                    last_error = Some(e);
                    if !self.config.dns.try_all {
                        break;
                    }
                }
            }
        }

        let Some((target, remote, decision)) = connected else {
            if let Some(e) = last_error {
                socks5::write_reply(&mut self.stream, e.to_reply(), socks5::unspecified_v4())
                    .await?;
                return Err(e);
            }
            self.metrics.socks_request_denied();
            socks5::write_reply(
                &mut self.stream,
                Reply::ConnectionNotAllowed,
                socks5::unspecified_v4(),
            )
            .await?;
            info!(peer = %self.peer, denied, "connect denied by socks rules");
            return Err(Error::AccessDenied);
        };
        self.metrics.socks_request_allowed();

        let bound = remote
            .local_addr()
            .unwrap_or_else(|_| socks5::unspecified_v4());
        socks5::write_reply(&mut self.stream, Reply::Succeeded, bound).await?;
        self.metrics.tcp_connect();
        info!(
            peer = %self.peer,
            dest = %target,
            rule_line = ?decision.source_line,
            rule_name = decision.rule_name.as_deref().unwrap_or(""),
            "connect established"
        );

        self.finish_connect(target, remote, req_host, decision)
            .await
    }

    /// CONNECT over the process-wide RDP DVC session. Hostnames are resolved by
    /// the remote agent, then the returned candidates pass through the same DNS
    /// deny/order policy and SOCKS ACL as direct egress before OPEN names an IP.
    #[cfg(all(windows, feature = "rdp"))]
    async fn handle_connect_rdp(
        mut self,
        request: Request,
        method: crate::config::AuthKind,
    ) -> Result<()> {
        let Some(connector) = self.rdp.clone() else {
            socks5::write_reply(
                &mut self.stream,
                Reply::NetworkUnreachable,
                socks5::unspecified_v4(),
            )
            .await?;
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "RDP transport is not initialized",
            )
            .into());
        };

        let req_host = match &request.dest {
            TargetAddr::Domain(host, _) => Some(host.as_str()),
            TargetAddr::Ip(_) => None,
        };
        let mut resolution = None;
        let targets = match &request.dest {
            TargetAddr::Ip(address) => crate::dns::apply_policy(vec![*address], &self.config.dns),
            TargetAddr::Domain(host, port) => {
                match connector
                    .resolve(host, *port, self.config.dns.timeout)
                    .await
                {
                    Ok(resolved) => {
                        let targets = crate::dns::apply_policy(
                            resolved.candidates().to_vec(),
                            &self.config.dns,
                        );
                        resolution = Some(resolved);
                        targets
                    }
                    Err(error) => {
                        let reply = rdp_io_reply(&error);
                        let error = Error::Io(error);
                        socks5::write_reply(&mut self.stream, reply, socks5::unspecified_v4())
                            .await?;
                        warn!(peer = %self.peer, dest = %request.dest, error = %error, "remote destination resolution failed");
                        return Err(error);
                    }
                }
            }
        };

        if targets.is_empty() {
            socks5::write_reply(
                &mut self.stream,
                Reply::HostUnreachable,
                socks5::unspecified_v4(),
            )
            .await?;
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "remote resolution returned no policy-allowed addresses",
            )
            .into());
        }
        let candidates: Vec<_> = if self.config.dns.try_all {
            targets
        } else {
            targets.into_iter().take(1).collect()
        };

        let mut denied = 0usize;
        let mut last_error = None;
        let mut connected = None;
        for target in candidates {
            let decision = self.authorize_connect_target(req_host, target, method);
            self.metrics.rule_hit(
                Scope::Socks,
                decision.verdict,
                decision.source_line,
                decision.rule_name.clone(),
            );
            if decision.verdict != Verdict::Pass {
                denied += 1;
                info!(peer = %self.peer, dest = %target, "RDP connect candidate denied by socks rule");
                continue;
            }

            // Like direct egress, `dns.tryall` moves on after any failure,
            // each attempt under its own connect timeout. A candidate that
            // timed out locally leaves its resolved stream cancelled, so
            // `open_candidate` dials the remaining ones on fresh streams.
            let opened = match resolution.as_mut() {
                Some(resolved) => resolved
                    .open_candidate(target, self.config.connect_timeout)
                    .await
                    .map_err(crate::rdp::mux::MuxError::into_io),
                None => connector.open_ip(target, self.config.connect_timeout).await,
            };
            match opened {
                Ok(remote) => {
                    connected = Some((target, remote, decision));
                    break;
                }
                Err(error) => {
                    warn!(peer = %self.peer, dest = %target, error = %error, "RDP remote connect failed");
                    last_error = Some(error);
                    if !self.config.dns.try_all {
                        break;
                    }
                }
            }
        }

        let Some((target, remote, decision)) = connected else {
            if let Some(error) = last_error {
                let reply = rdp_io_reply(&error);
                socks5::write_reply(&mut self.stream, reply, socks5::unspecified_v4()).await?;
                return Err(Error::Io(error));
            }
            self.metrics.socks_request_denied();
            socks5::write_reply(
                &mut self.stream,
                Reply::ConnectionNotAllowed,
                socks5::unspecified_v4(),
            )
            .await?;
            info!(peer = %self.peer, denied, "RDP connect denied by socks rules");
            return Err(Error::AccessDenied);
        };

        self.metrics.socks_request_allowed();
        let bound = remote.bound_address();
        socks5::write_reply(&mut self.stream, Reply::Succeeded, bound).await?;
        self.metrics.tcp_connect();
        info!(
            peer = %self.peer,
            dest = %target,
            bound = %bound,
            rule_line = ?decision.source_line,
            rule_name = decision.rule_name.as_deref().unwrap_or(""),
            "RDP connect established"
        );
        self.finish_connect_rdp(target, remote, req_host, decision)
            .await
    }

    #[cfg(all(windows, feature = "rdp"))]
    async fn finish_connect_rdp(
        mut self,
        target: SocketAddr,
        mut remote: crate::rdp::mux::RdpStream,
        req_host: Option<&str>,
        decision: crate::acl::RuleDecision,
    ) -> Result<()> {
        #[cfg(not(feature = "plugins"))]
        let _ = req_host;
        let throttle = self.throttle(decision.bandwidth.as_ref());

        #[cfg(feature = "plugins")]
        if !self.plugins.is_empty() {
            return self
                .finish_connect_rdp_with_plugins(target, remote, req_host, decision, throttle)
                .await;
        }

        let closed = remote.closed();
        let end = relay::relay_generic_until_counted(
            &mut self.stream,
            &mut remote,
            self.config.io_timeout,
            throttle,
            closed,
        )
        .await;
        if end.result.is_err() {
            remote.set_close_reason(crate::rdp::protocol::CloseReason::Io);
        }
        // Count the bytes even when the relay failed: they were forwarded.
        let (up, down) = (end.up, end.down);
        self.metrics.tcp_relay_closed(up, down);
        end.result?;
        debug!(peer = %self.peer, dest = %target, up, down, "RDP connect closed");
        Ok(())
    }

    #[cfg(all(windows, feature = "rdp", feature = "plugins"))]
    async fn finish_connect_rdp_with_plugins(
        mut self,
        target: SocketAddr,
        mut remote: crate::rdp::mux::RdpStream,
        req_host: Option<&str>,
        decision: crate::acl::RuleDecision,
        throttle: Option<Throttle>,
    ) -> Result<()> {
        use crate::plugin::{FlowCtx, FlowDecision, FlowStats, RuleInfo, TagSet};

        let mut ctx = FlowCtx {
            client: self.peer,
            proxy: self.local,
            command: Command::Connect,
            protocol: Protocol::Tcp,
            dest_host: req_host,
            dest: target,
            rule: RuleInfo::from_decision(&decision),
            tags: TagSet::new(),
        };
        // How many plugins had `on_flow` started, so `on_flow_end` reaches
        // exactly those (a deny or timeout stops the chain part-way).
        let mut consulted = 0;
        let flow_decision = match tokio::time::timeout(
            self.config.handshake_timeout,
            self.plugins.on_flow_counted(&mut ctx, &mut consulted),
        )
        .await
        {
            Ok(decision) => decision,
            Err(_) => {
                remote.set_close_reason(crate::rdp::protocol::CloseReason::Cancelled);
                self.plugins
                    .on_flow_end_for(&ctx, &FlowStats::new(0, 0), consulted)
                    .await;
                return Ok(());
            }
        };
        if let FlowDecision::Deny(reason) = flow_decision {
            remote.set_close_reason(crate::rdp::protocol::CloseReason::Cancelled);
            info!(peer = %self.peer, dest = %target, reason, "RDP flow denied by plugin");
            self.plugins
                .on_flow_end_for(&ctx, &FlowStats::new(0, 0), consulted)
                .await;
            return Ok(());
        }
        // The current plugin SDK transfers relay ownership when `intercept`
        // returns Some, but its StreamArgs require a TcpStream. An RDP logical
        // stream cannot satisfy that contract, so do not invoke (and discard)
        // interceptors merely to detect their presence. Control-plane flow hooks
        // remain supported here; data-plane interception is an explicit MVP gap.
        let closed = remote.closed();
        let end = relay::relay_generic_until_counted(
            &mut self.stream,
            &mut remote,
            self.config.io_timeout,
            throttle,
            closed,
        )
        .await;
        if end.result.is_err() {
            remote.set_close_reason(crate::rdp::protocol::CloseReason::Io);
        }
        // Report and count the bytes even when the relay failed: they were
        // forwarded.
        let (up, down) = (end.up, end.down);
        self.plugins
            .on_flow_end(&ctx, &FlowStats::new(up, down))
            .await;
        self.metrics.tcp_relay_closed(up, down);
        end.result?;
        Ok(())
    }

    /// Runs the CONNECT relay to completion. Without the `plugins` feature (or with
    /// no plugins registered) this is today's opaque relay, byte-for-byte; with an
    /// active plugin it runs the control-plane hooks and any stream interceptor.
    async fn finish_connect(
        self,
        target: SocketAddr,
        remote: TcpStream,
        req_host: Option<&str>,
        decision: crate::acl::RuleDecision,
    ) -> Result<()> {
        // `req_host` feeds the plugin `FlowCtx`; without the feature it is unused.
        #[cfg(not(feature = "plugins"))]
        let _ = req_host;

        let throttle = self.throttle(decision.bandwidth.as_ref());

        // The zero-cost gate: with plugins registered, take the plugin path;
        // otherwise fall through to the unchanged relay.
        #[cfg(feature = "plugins")]
        if !self.plugins.is_empty() {
            return self
                .finish_connect_with_plugins(target, remote, req_host, decision, throttle)
                .await;
        }

        let end = relay::relay_tcp(self.stream, remote, self.config.io_timeout, throttle).await;
        // Count the bytes even when the relay failed (a reset after a transfer
        // is common): they were forwarded.
        self.metrics.tcp_relay_closed(end.up, end.down);
        end.result?;
        debug!(peer = %self.peer, dest = %target, up = end.up, down = end.down, "connect closed");
        Ok(())
    }

    #[cfg(feature = "plugins")]
    async fn finish_connect_with_plugins(
        self,
        target: SocketAddr,
        remote: TcpStream,
        req_host: Option<&str>,
        decision: crate::acl::RuleDecision,
        throttle: Option<Throttle>,
    ) -> Result<()> {
        use crate::plugin::{FlowCtx, FlowDecision, FlowStats, RuleInfo, StreamArgs, TagSet};

        let mut ctx = FlowCtx {
            client: self.peer,
            proxy: self.local,
            command: Command::Connect,
            protocol: Protocol::Tcp,
            dest_host: req_host,
            dest: target,
            rule: RuleInfo::from_decision(&decision),
            tags: TagSet::new(),
        };

        // Control plane. `on_flow` is a fast per-flow hook, so it is bounded by the
        // handshake timeout like every other pre-relay step — a hung plugin must not
        // pin a connection permit and the connected target indefinitely. A deny (or
        // timeout) after the SOCKS success reply can only close the connection; the
        // client sees `Succeeded` then an immediate close.
        //
        // A deny or timeout is still an end-of-flow: earlier plugins ran `on_flow`
        // and returned `Continue` (allocating per-flow state), so `on_flow_end` must
        // still fire to pair with them.
        //
        // `consulted` counts the plugins whose `on_flow` was started, so that
        // `on_flow_end` reaches exactly those: plugins after a deny (or after the
        // one that timed out) never saw this flow begin.
        let mut consulted = 0;
        let flow_decision = match tokio::time::timeout(
            self.config.handshake_timeout,
            self.plugins.on_flow_counted(&mut ctx, &mut consulted),
        )
        .await
        {
            Ok(flow_decision) => flow_decision,
            Err(_) => {
                info!(peer = %self.peer, dest = %target, "on_flow timed out; closing");
                self.plugins
                    .on_flow_end_for(&ctx, &FlowStats::new(0, 0), consulted)
                    .await;
                return Ok(());
            }
        };
        if let FlowDecision::Deny(reason) = flow_decision {
            info!(peer = %self.peer, dest = %target, reason, "flow denied by plugin");
            self.plugins
                .on_flow_end_for(&ctx, &FlowStats::new(0, 0), consulted)
                .await;
            return Ok(());
        }

        // Data plane. The first plugin to claim the flow owns the relay; otherwise
        // the opaque relay runs.
        // An interceptor reports its byte counts only on success; the opaque
        // relay reports them on every path, so a relay that fails after moving
        // data is still counted.
        let (up, down, result) = match self.plugins.intercept(&ctx) {
            Some(interceptor) => {
                let args = StreamArgs::from_engine(
                    self.stream,
                    remote,
                    target,
                    self.config.io_timeout,
                    throttle,
                );
                match interceptor.run(args).await {
                    Ok(stats) => (stats.to_target, stats.to_client, Ok(())),
                    Err(error) => (0, 0, Err(error)),
                }
            }
            None => {
                let end =
                    relay::relay_tcp(self.stream, remote, self.config.io_timeout, throttle).await;
                (end.up, end.down, end.result)
            }
        };

        // `on_flow_end` pairs with `on_flow`: fire it whenever `on_flow` ran, even if
        // the relay/interceptor errored (a MITM interceptor makes an error the common
        // case), so a plugin's per-flow state is always torn down.
        self.plugins
            .on_flow_end(&ctx, &FlowStats::new(up, down))
            .await;
        self.metrics.tcp_relay_closed(up, down);
        result?;
        debug!(peer = %self.peer, dest = %target, up, down, "connect closed");
        Ok(())
    }

    fn authorize_connect_target(
        &self,
        host: Option<&str>,
        target: SocketAddr,
        method: crate::config::AuthKind,
    ) -> crate::acl::RuleDecision {
        let ctx = SocksContext {
            client_ip: self.peer.ip().to_canonical(),
            client_port: self.peer.port(),
            dest_host: host,
            // `target` is already canonical (the resolver collapses mapped
            // addresses); canonicalise again defensively so a CIDR `to:` rule
            // can never be dodged with an `::ffff:` literal.
            dest_ip: target.ip().to_canonical(),
            dest_port: target.port(),
            command: Command::Connect,
            protocol: Protocol::Tcp,
            method,
        };
        self.config.rules.evaluate_socks_detail(&ctx)
    }

    /// The address to advertise in the UDP ASSOCIATE reply: the configured
    /// `udp.advertise` host matching this client's address family (keeping the
    /// real bound relay port), or the bound relay address when nothing applies
    /// (unset, a hostname that can't be resolved, or no address for the family). A
    /// hostname is resolved here through the async resolver — bounded by
    /// `dns.timeout` and singleflight-coalesced (and cached when `dns.cachettl` is
    /// set) — so config load never does DNS.
    async fn advertised_reply_addr(&self, relay_addr: SocketAddr) -> SocketAddr {
        let Some(advertise) = &self.config.udp_advertise else {
            return relay_addr;
        };
        let candidates: Vec<IpAddr> = match advertise {
            UdpAdvertise::Ip(ip) => vec![*ip],
            UdpAdvertise::Host(host) => match self
                .dns_resolver
                .resolve_host(host, self.config.dns.cache_ttl, self.config.dns.timeout)
                .await
            {
                Ok(ips) => ips,
                Err(e) => {
                    warn!(
                        peer = %self.peer,
                        host = %host,
                        error = %e,
                        "udp.advertise hostname could not be resolved; advertising the bound relay address"
                    );
                    Vec::new()
                }
            },
        };
        // Key on the client's (peer) family, not the bound address: it is the
        // family the client will send its UDP datagrams from and expects in the
        // BND.ADDR. (The two match here, but the peer is the direct intent.)
        match advertise_ip_for_family(&candidates, self.peer.ip()) {
            Some(ip) => {
                let mut advertised = relay_addr;
                advertised.set_ip(ip);
                advertised
            }
            None => {
                if !candidates.is_empty() {
                    // Configured/resolved, but nothing for this client's family, so
                    // it gets the bound (possibly private/LAN) address.
                    warn!(
                        peer = %self.peer,
                        relay = %relay_addr,
                        "udp.advertise has no address for this client's family; advertising the bound relay address, which may be unreachable behind NAT"
                    );
                }
                relay_addr
            }
        }
    }

    /// Handles a UDP ASSOCIATE request.
    async fn handle_udp_associate(
        mut self,
        request: Request,
        method: crate::config::AuthKind,
    ) -> Result<()> {
        if self.config.egress == Egress::Rdp {
            socks5::write_reply(
                &mut self.stream,
                Reply::CommandNotSupported,
                socks5::unspecified_v4(),
            )
            .await?;
            info!(peer = %self.peer, "UDP ASSOCIATE is unsupported with RDP egress");
            return Err(Error::CommandNotSupported);
        }
        // Authorise the command before allocating any resources: if no socks
        // rule could ever permit UDP for this client (e.g. a `command: connect`
        // only policy), reject now rather than binding sockets and replying
        // success only for the per-datagram checks to drop every datagram while
        // the association lingers until the idle timeout. Per-datagram
        // destination checks still run for clients that pass this gate.
        if !self.config.rules.udp_associate_reachable(
            self.peer.ip().to_canonical(),
            self.peer.port(),
            method,
        ) {
            self.metrics.socks_request_denied();
            socks5::write_reply(
                &mut self.stream,
                Reply::ConnectionNotAllowed,
                socks5::unspecified_v4(),
            )
            .await?;
            info!(peer = %self.peer, "udp associate denied by socks rules");
            return Err(Error::AccessDenied);
        }

        // The relay socket is bound on the same interface the client reached us
        // on, so the address we advertise is reachable by the client.
        // `bind_udp_in_range` canonicalises an IPv4-mapped local (`::ffff:`) to
        // AF_INET: Darwin will not deliver IPv4 UDP to an AF_INET6 socket bound
        // to a specific mapped address, even when the TCP accept succeeded.
        // PROXY can advertise a logical client family that does not match the
        // physical TCP socket; refuse that combination rather than succeeding
        // the ASSOCIATE and then dropping every datagram.
        let Some(relay_bind_ip) = udp_client_facing_bind_ip(self.local.ip(), self.peer.ip()) else {
            warn!(
                peer = %self.peer,
                local = %self.local,
                "udp associate rejected: PROXY client family does not match the listening socket"
            );
            socks5::write_reply(
                &mut self.stream,
                Reply::GeneralFailure,
                socks5::unspecified_v4(),
            )
            .await?;
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "UDP ASSOCIATE client family does not match the listening socket",
            )));
        };
        let relay_socket = match bind_udp_in_range(relay_bind_ip, self.config.udp_port_range).await
        {
            Ok(s) => s,
            Err(e) => {
                warn!(peer = %self.peer, error = %e, "failed to bind UDP relay socket");
                socks5::write_reply(
                    &mut self.stream,
                    Reply::GeneralFailure,
                    socks5::unspecified_v4(),
                )
                .await?;
                return Err(Error::Io(e));
            }
        };
        // The outbound socket carries traffic to/from remote peers, sourced from
        // the configured external address. `outbound_dual` is true when it is a
        // dual-stack IPv6 socket (so IPv4 destinations are sent in `::ffff:`
        // mapped form); see `bind_outbound_udp`.
        let (outbound, outbound_dual) = match bind_outbound_udp(self.config.external).await {
            Ok(pair) => pair,
            Err(e) => {
                socks5::write_reply(
                    &mut self.stream,
                    Reply::GeneralFailure,
                    socks5::unspecified_v4(),
                )
                .await?;
                return Err(Error::Io(e));
            }
        };
        // Enlarge the relay sockets' kernel buffers so sustained high-rate UDP
        // (e.g. a VPN tunnel) tolerates scheduling bursts without the kernel
        // dropping datagrams. Best-effort; the OS may clamp the request (on
        // Linux, to net.core.{r,w}mem_max).
        relay::tune_udp_buffers(&relay_socket);
        relay::tune_udp_buffers(&outbound);

        let relay_addr = relay_socket
            .local_addr()
            .unwrap_or_else(|_| socks5::unspecified_v4());
        // Always advertise the canonical address so a v4 client gets ATYP=0x01
        // rather than an IPv6-mapped encoding. After the bind above this is a
        // no-op for the mapped case (the socket is already AF_INET); a genuine
        // IPv6 address is unchanged.
        let relay_addr = SocketAddr::new(relay_addr.ip().to_canonical(), relay_addr.port());
        // Advertise the configured public host (with the real relay port) so a
        // client reaching us via NAT is told an address it can send to; a hostname
        // is resolved here via the async resolver. Falls back to the bound relay
        // address when unset, unresolvable, or with no address for this family.
        let advertised = self.advertised_reply_addr(relay_addr).await;
        socks5::write_reply(&mut self.stream, Reply::Succeeded, advertised).await?;
        info!(peer = %self.peer, relay = %relay_addr, advertised = %advertised, "udp associate established");

        let client_endpoint = requested_udp_endpoint(&request.dest, self.peer.ip());

        // Build a per-destination authoriser that reuses the socks rule set.
        let config = self.config.clone();
        let metrics = self.metrics.clone();
        let client_ip = self.peer.ip();
        let client_port = self.peer.port();
        let authorize = move |host: Option<&str>, dest_ip: IpAddr, dest_port: u16| -> bool {
            let ctx = SocksContext {
                // Canonicalise for rule matching so IPv4 CIDR rules apply to
                // mapped addresses; `client_ip` keeps its original form for
                // logging (the relay canonicalises it for its own source check).
                client_ip: client_ip.to_canonical(),
                client_port,
                dest_host: host,
                dest_ip: dest_ip.to_canonical(),
                dest_port,
                command: Command::UdpAssociate,
                protocol: Protocol::Udp,
                method,
            };
            let decision = config.rules.evaluate_socks_detail(&ctx);
            if decision.verdict == Verdict::Pass {
                metrics.rule_hit(
                    Scope::Socks,
                    Verdict::Pass,
                    decision.source_line,
                    decision.rule_name.clone(),
                );
                true
            } else {
                metrics.rule_hit(
                    Scope::Socks,
                    Verdict::Block,
                    decision.source_line,
                    decision.rule_name.clone(),
                );
                metrics.udp_client_packet_denied();
                debug!(
                    peer = %client_ip,
                    dest = %SocketAddr::new(dest_ip, dest_port),
                    rule_line = ?decision.source_line,
                    rule_name = decision.rule_name.as_deref().unwrap_or(""),
                    "UDP packet denied by socks rule"
                );
                false
            }
        };

        self.metrics.udp_association_started();
        let metrics = self.metrics.clone();
        // Per-rule bandwidth applies to CONNECT relays; UDP uses the per-client
        // limit only (datagrams may match different rules each).
        let throttle = self.throttle(None);
        let options = relay::UdpAssociateOptions {
            client_ip,
            client_endpoint,
            idle: self.config.udp_timeout,
            dns_policy: self.config.dns.clone(),
            dns_resolver: self.dns_resolver.clone(),
            metrics: self.metrics.clone(),
            throttle,
            outbound_dual,
            strict_reply: self.config.udp_strict_reply,
        };

        // The per-datagram plugin verdict. With no plugins (or the feature off) it
        // is a forward-all closure the compiler monomorphizes away, leaving the UDP
        // relay byte-for-byte as it was.
        #[cfg(feature = "plugins")]
        let run_result = if self.plugins.is_empty() {
            relay::run_udp_associate(
                self.stream,
                relay_socket,
                outbound,
                options,
                authorize,
                |_, _, _| true,
            )
            .await
        } else {
            // Offer the association for takeover (native QUIC/HTTP-3 MITM) before
            // the per-datagram verdict path. The first plugin to claim it owns the
            // whole association; a taken-over association never runs on_datagram.
            let requested_host = match &request.dest {
                TargetAddr::Domain(d, _) => Some(d.as_str()),
                TargetAddr::Ip(_) => None,
            };
            let actx = crate::plugin::AssociateCtx::new(
                self.peer,
                self.local,
                Command::UdpAssociate,
                Protocol::Udp,
                advertised,
                requested_host,
                client_endpoint,
                crate::plugin::TagSet::new(),
            );
            match self.plugins.intercept_association(&actx) {
                Some(interceptor) => {
                    let authorizer: crate::relay::DatagramAuthorizer = Arc::new(authorize);
                    relay::drive_owned_association(
                        self.stream,
                        relay_socket,
                        outbound,
                        options,
                        authorizer,
                        interceptor,
                    )
                    .await
                }
                None => {
                    let host = self.plugins.clone();
                    // v1 UDP has no association-level control plane yet, so datagram
                    // tags are empty; a plugin's on_datagram keys on
                    // direction/dst/payload.
                    let tags = crate::plugin::TagSet::new();
                    let on_datagram =
                        move |is_reply: bool, dst: SocketAddr, payload: &[u8]| -> bool {
                            use crate::plugin::{DatagramCtx, DatagramVerdict, Direction};
                            let dir = if is_reply {
                                Direction::TargetToClient
                            } else {
                                Direction::ClientToTarget
                            };
                            host.on_datagram(&DatagramCtx {
                                dir,
                                dst,
                                payload,
                                tags: &tags,
                            }) != DatagramVerdict::Drop
                        };
                    relay::run_udp_associate(
                        self.stream,
                        relay_socket,
                        outbound,
                        options,
                        authorize,
                        on_datagram,
                    )
                    .await
                }
            }
        };

        #[cfg(not(feature = "plugins"))]
        let run_result = relay::run_udp_associate(
            self.stream,
            relay_socket,
            outbound,
            options,
            authorize,
            |_, _, _| true,
        )
        .await;

        metrics.udp_association_closed();
        run_result?;

        debug!(peer = %self.peer, "udp associate closed");
        Ok(())
    }

    fn record_auth_failure(&self) {
        self.abuse.record_auth_failure(self.peer.ip());
    }

    /// Builds the throttle governing this connection's relay: the shared
    /// per-client bucket (`byterate`) and, for a CONNECT whose matching `socks`
    /// rule sets `bandwidth`, a fresh per-session bucket. `None` when neither
    /// applies, so the relay hot path stays allocation- and lock-free.
    fn throttle(&self, rule_bandwidth: Option<&RateLimit>) -> Option<Throttle> {
        let client_bucket = self.throttle_bucket.clone();
        let rule_bucket = rule_bandwidth.and_then(|limit| {
            TokenBucket::from_rate_window(limit.limit, limit.window, Instant::now())
                .map(|b| Arc::new(Mutex::new(b)))
        });
        if client_bucket.is_none() && rule_bucket.is_none() {
            return None;
        }
        let mut throttle = Throttle::new();
        if let Some(bucket) = client_bucket {
            throttle = throttle.with_bucket(bucket);
        }
        if let Some(bucket) = rule_bucket {
            throttle = throttle.with_bucket(bucket);
        }
        Some(throttle)
    }
}

#[cfg(all(windows, feature = "rdp"))]
fn rdp_io_reply(error: &io::Error) -> Reply {
    use crate::rdp::mux::MuxError;
    use crate::rdp::protocol::OpenErrorCode;

    if let Some(error) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<MuxError>())
    {
        return match error {
            MuxError::Remote { code, .. } => match code {
                OpenErrorCode::General | OpenErrorCode::ResourceLimit => Reply::GeneralFailure,
                OpenErrorCode::PolicyDenied => Reply::ConnectionNotAllowed,
                OpenErrorCode::NetworkUnreachable => Reply::NetworkUnreachable,
                OpenErrorCode::HostUnreachable => Reply::HostUnreachable,
                OpenErrorCode::ConnectionRefused => Reply::ConnectionRefused,
                OpenErrorCode::Timeout => Reply::TtlExpired,
                OpenErrorCode::AddressTypeUnsupported => Reply::AddressTypeNotSupported,
            },
            MuxError::Timeout => Reply::TtlExpired,
            MuxError::Unavailable | MuxError::SessionClosed(_) | MuxError::Transport(_) => {
                Reply::NetworkUnreachable
            }
            MuxError::ResourceLimit
            | MuxError::StreamIdExhausted
            | MuxError::InvalidState(_)
            | MuxError::InvalidCandidate(_)
            | MuxError::Protocol(_) => Reply::GeneralFailure,
        };
    }

    match error.kind() {
        io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
        io::ErrorKind::TimedOut => Reply::TtlExpired,
        io::ErrorKind::HostUnreachable | io::ErrorKind::AddrNotAvailable => Reply::HostUnreachable,
        io::ErrorKind::PermissionDenied => Reply::ConnectionNotAllowed,
        io::ErrorKind::Unsupported => Reply::AddressTypeNotSupported,
        io::ErrorKind::OutOfMemory | io::ErrorKind::InvalidData | io::ErrorKind::Other => {
            Reply::GeneralFailure
        }
        _ => Reply::NetworkUnreachable,
    }
}

async fn with_timeout<T, F>(timeout: Duration, operation: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::time::timeout(timeout, operation)
        .await
        .map_err(|_| Error::Timeout)?
}

/// From resolved candidate IPs, the one matching `client`'s canonical address
/// family (an IPv4-mapped client address counts as IPv4). The caller applies the
/// real bound port via `set_ip` and falls back to the bound address on `None`.
fn advertise_ip_for_family(candidates: &[IpAddr], client: IpAddr) -> Option<IpAddr> {
    let want_v4 = client.to_canonical().is_ipv4();
    candidates
        .iter()
        .map(|ip| ip.to_canonical())
        .find(|ip| ip.is_ipv4() == want_v4)
}

fn requested_udp_endpoint(dest: &TargetAddr, client_ip: IpAddr) -> Option<SocketAddr> {
    let TargetAddr::Ip(addr) = dest else {
        return None;
    };
    if addr.port() == 0 {
        return None;
    }
    // Canonicalise *before* unspecified/equality tests so a dual-stack client
    // that sends `[::ffff:0.0.0.0]:P` still locks to the authenticated peer IP
    // and declared port instead of falling through to first-datagram-wins.
    // Match mapped `::ffff:a.b.c.d` against a plain-IPv4 DST.ADDR the same way.
    let dest_ip = addr.ip().to_canonical();
    let client_ip = client_ip.to_canonical();
    if dest_ip.is_unspecified() || dest_ip == client_ip {
        let mut endpoint = *addr;
        endpoint.set_ip(client_ip);
        return Some(endpoint);
    }
    None
}

/// Client-facing UDP relay bind IP. PROXY protocol can replace the logical
/// client with a different address family than the physical TCP socket; a
/// mismatch cannot share one UDP socket, so the caller must fail closed.
fn udp_client_facing_bind_ip(local: IpAddr, peer: IpAddr) -> Option<IpAddr> {
    let local = local.to_canonical();
    let peer = peer.to_canonical();
    if local.is_ipv4() == peer.is_ipv4() {
        Some(local)
    } else {
        None
    }
}

/// Binds a UDP relay socket on `ip`. With a configured `range`, scans the
/// inclusive port range starting from a pseudo-random offset — so concurrent
/// associations spread across the range instead of contending on its low end,
/// and the advertised `BND.PORT` is not trivially predictable — and returns
/// `AddrInUse` if no port in the range can be bound. Without a range it binds an
/// OS-assigned ephemeral port (the historical default).
///
/// IPv4-mapped addresses (`::ffff:a.b.c.d`) are bound as plain IPv4. Darwin does
/// not deliver IPv4 UDP to an AF_INET6 socket bound to a specific mapped
/// address, so keeping the mapped form would accept UDP ASSOCIATE and then
/// silently drop every client datagram.
async fn bind_udp_in_range(ip: IpAddr, range: Option<PortRange>) -> io::Result<UdpSocket> {
    let ip = ip.to_canonical();
    let Some(range) = range else {
        return UdpSocket::bind((ip, 0)).await;
    };
    let span = u32::from(range.max - range.min) + 1;
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let start = scan_start_offset(seed, COUNTER.fetch_add(1, Ordering::Relaxed), span);
    for i in 0..span {
        let port = range.min + ((start + i) % span) as u16;
        match UdpSocket::bind((ip, port)).await {
            Ok(socket) => return Ok(socket),
            // Skip a port we cannot bind right now — already in use, or not
            // permitted for this process (e.g. a privileged port < 1024 when the
            // range dips below it) — since a later port in the range may still
            // bind. Errors that apply to the bind address regardless of port
            // (e.g. the address is not local) repeat for every port, so fail fast.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
            {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        format!(
            "no bindable UDP port in configured udp.portrange {}-{}",
            range.min, range.max
        ),
    ))
}

/// Binds the remote-facing UDP socket, returning it with a flag that is `true`
/// when it is a dual-stack IPv6 socket.
///
/// When `external` is unspecified (the default `0.0.0.0`, or `::`) the operator
/// did not pin a source address, so we prefer a dual-stack IPv6 socket and can
/// reach both IPv4 and IPv6 destinations — mirroring the per-target family
/// choice the TCP path makes. The caller must then send IPv4 destinations in
/// `::ffff:` mapped form (that is what the returned flag signals). If IPv6 is
/// disabled or unsupported (some container environments, older kernels) the
/// dual-stack bind fails, so we fall back to a plain IPv4 socket — IPv6
/// destinations then surface as counted `send_to` failures rather than breaking
/// UDP entirely. A concrete `external` pins the source family; the other family
/// is then legitimately unreachable, and a datagram to it surfaces as a counted
/// `send_to` failure rather than a silent drop.
async fn bind_outbound_udp(external: IpAddr) -> io::Result<(UdpSocket, bool)> {
    use std::net::Ipv4Addr;

    let external = external.to_canonical();
    if external.is_unspecified() {
        match bind_dual_stack_udp() {
            Ok(socket) => return Ok((socket, true)),
            Err(e) => {
                debug!(error = %e, "dual-stack UDP bind failed; falling back to IPv4-only");
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
                return Ok((socket, false));
            }
        }
    }
    // A concrete `external` pins the source family; the address determines it.
    let socket = UdpSocket::bind((external, 0)).await?;
    Ok((socket, false))
}

/// Binds a dual-stack IPv6 UDP socket on the unspecified address, so it can
/// reach both IPv4 (as `::ffff:` mapped) and IPv6 destinations. Returns an error
/// when IPv6 is unavailable, letting the caller fall back to IPv4.
fn bind_dual_stack_udp() -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::Ipv6Addr;

    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    // Accept and emit IPv4 as `::ffff:` mapped. Windows defaults IPV6_V6ONLY on,
    // so set it explicitly for portable dual-stack.
    socket.set_only_v6(false)?;
    // tokio's `from_std` requires a non-blocking socket.
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

/// Pseudo-random start offset (`0..span`) for the UDP port scan. The atomic
/// `count` is XORed with the clock seed so consecutive associations always get
/// distinct offsets even when the system clock is coarse (e.g. ~1-15 ms on
/// Windows and some VMs), where `subsec_nanos()` alone is a multiple of the
/// resolution and `% span` would collapse to 0 whenever `span` divides it.
fn scan_start_offset(seed_nanos: u32, count: u32, span: u32) -> u32 {
    (seed_nanos ^ count) % span
}

/// Establishes an outbound TCP connection to `target`, optionally bound to the
/// configured `external` source address, subject to `timeout`.
async fn connect_remote(
    target: SocketAddr,
    external: IpAddr,
    timeout: std::time::Duration,
) -> Result<TcpStream> {
    let external = external.to_canonical();
    let socket = match target {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };

    // Only bind an explicit source when the family matches and a concrete
    // address was configured; otherwise let the OS choose.
    match (external, target) {
        (IpAddr::V4(ip), SocketAddr::V4(_)) if !ip.is_unspecified() => {
            socket.bind(SocketAddr::new(IpAddr::V4(ip), 0))?;
        }
        (IpAddr::V6(ip), SocketAddr::V6(_)) if !ip.is_unspecified() => {
            socket.bind(SocketAddr::new(IpAddr::V6(ip), 0))?;
        }
        _ => {}
    }

    let stream = tokio::time::timeout(timeout, socket.connect(target))
        .await
        .map_err(|_| Error::Timeout)??;
    // Match the client-side socket: interactive proxied traffic benefits more
    // from low latency than from Nagle coalescing on either leg.
    if let Err(e) = stream.set_nodelay(true) {
        debug!(target = %target, error = %e, "failed to set TCP_NODELAY on outbound socket");
    }
    // Likewise detect a destination that vanished without closing.
    if let Err(e) = crate::util::enable_tcp_keepalive(&stream) {
        debug!(target = %target, error = %e, "failed to enable TCP keepalive on outbound socket");
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn permissive_rdp_config() -> Config {
        Config::parse(
            "internal: 127.0.0.1:0\n\
             egress: rdp\n\
             client pass { from: 0.0.0.0/0 to: 0.0.0.0/0 }\n\
             socks pass { from: 0.0.0.0/0 to: 0.0.0.0/0 protocol: tcp udp command: connect udpassociate }",
        )
        .unwrap()
    }

    async fn rdp_test_connection(
        config: Config,
    ) -> (TcpStream, tokio::task::JoinHandle<Result<()>>, Arc<Metrics>) {
        // Construct the request handler directly so the fail-closed guard is
        // exercised on every platform, including builds that reject RDP at
        // startup, without connecting to an operator's live named-pipe bridge.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(local).await.unwrap();
        let (proxy, peer) = listener.accept().await.unwrap();
        let metrics = Metrics::new();
        let resources = ConnectionResources {
            abuse: AbuseControls::new(config.rate_limits.clone()),
            config: Arc::new(config),
            users: Arc::new(UserDb::new()),
            command_auth: None,
            metrics: metrics.clone(),
            dns_resolver: Arc::new(DnsResolver::new()),
            throttle_bucket: None,
            #[cfg(feature = "plugins")]
            plugins: Arc::new(crate::plugin::PluginHost::default()),
            #[cfg(all(windows, feature = "rdp"))]
            rdp: None,
        };
        let handler = tokio::spawn(
            Connection::new(ClientStream::Tcp(proxy), peer, local, resources).handle(),
        );
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut selection = [0; 2];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut selection))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(selection, [5, 0]);
        (client, handler, metrics)
    }

    #[tokio::test]
    async fn unsupported_address_type_reply_precedes_egress_selection() {
        for egress in [Egress::Direct, Egress::Rdp] {
            let mut config = permissive_rdp_config();
            config.egress = egress;
            let (mut client, handler, metrics) = rdp_test_connection(config).await;

            // No address length is defined for ATYP 2. The header alone must
            // reject immediately, without waiting for a guessed address format
            // or requiring an available RDP connector.
            client.write_all(&[5, 1, 0, 2]).await.unwrap();
            let mut reply = [0; 10];
            tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut reply))
                .await
                .expect("unsupported ATYP must reply without resolving or connecting")
                .unwrap();
            assert_eq!(reply, [5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
            let result = tokio::time::timeout(Duration::from_secs(1), handler)
                .await
                .expect("the rejected request must end the connection")
                .unwrap();
            assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Unsupported));
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert!(metrics
                .render_prometheus()
                .contains("alighieri_tcp_connects_total 0\n"));
        }
    }

    #[tokio::test]
    async fn rdp_udp_associate_fails_closed_before_udp_resource_allocation() {
        // An occupied relay range would produce GeneralFailure if UDP binding
        // were reached; a permissive ACL would otherwise allow direct egress.
        let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        let mut config = permissive_rdp_config();
        config.udp_port_range = Some(PortRange {
            min: port,
            max: port,
        });
        config.udp_advertise = Some(UdpAdvertise::Host("must-not-resolve.invalid".into()));
        let (mut client, handler, metrics) = rdp_test_connection(config).await;

        client
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0; 10];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut reply))
            .await
            .expect("unsupported UDP must fail before DNS or socket allocation")
            .unwrap();
        assert_eq!(reply, [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            handler.await.unwrap(),
            Err(Error::CommandNotSupported)
        ));
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        let counters = metrics.render_prometheus();
        assert!(counters.contains("alighieri_udp_associations_total 0\n"));
        assert!(counters.contains("alighieri_udp_associations_active 0\n"));
    }

    #[tokio::test]
    async fn unavailable_rdp_connect_never_falls_back_to_a_direct_socket() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let (mut client, handler, _) = rdp_test_connection(permissive_rdp_config()).await;
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&port.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        #[cfg(all(windows, feature = "rdp"))]
        let expected_reply = 3;
        #[cfg(not(all(windows, feature = "rdp")))]
        let expected_reply = 1;
        assert_eq!(reply, [5, expected_reply, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(handler.await.unwrap().is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "RDP failure must never create a direct destination connection"
        );
    }

    #[cfg(all(windows, feature = "rdp"))]
    #[test]
    fn rdp_mux_errors_preserve_socks_reply_semantics() {
        use crate::rdp::mux::MuxError;
        use crate::rdp::protocol::OpenErrorCode;

        let cases = [
            (OpenErrorCode::General, Reply::GeneralFailure),
            (OpenErrorCode::PolicyDenied, Reply::ConnectionNotAllowed),
            (OpenErrorCode::NetworkUnreachable, Reply::NetworkUnreachable),
            (OpenErrorCode::HostUnreachable, Reply::HostUnreachable),
            (OpenErrorCode::ConnectionRefused, Reply::ConnectionRefused),
            (OpenErrorCode::Timeout, Reply::TtlExpired),
            (OpenErrorCode::ResourceLimit, Reply::GeneralFailure),
            (
                OpenErrorCode::AddressTypeUnsupported,
                Reply::AddressTypeNotSupported,
            ),
        ];

        for (code, expected) in cases {
            let error = MuxError::Remote {
                code,
                diagnostic: "remote failure".into(),
            };
            assert_eq!(rdp_io_reply(&error.into_io()), expected);
        }
        assert_eq!(
            rdp_io_reply(&io::Error::from(io::ErrorKind::HostUnreachable)),
            Reply::HostUnreachable
        );
        assert_eq!(
            rdp_io_reply(&MuxError::ResourceLimit.into_io()),
            Reply::GeneralFailure
        );
    }

    #[test]
    fn requested_udp_endpoint_uses_concrete_matching_client_addr() {
        let client_ip = "127.0.0.1".parse().unwrap();
        let endpoint = requested_udp_endpoint(
            &TargetAddr::Ip("127.0.0.1:53000".parse().unwrap()),
            client_ip,
        );
        assert_eq!(endpoint, Some("127.0.0.1:53000".parse().unwrap()));
    }

    #[test]
    fn requested_udp_endpoint_maps_unspecified_ip_to_client_ip() {
        let client_ip = "127.0.0.1".parse().unwrap();
        let endpoint =
            requested_udp_endpoint(&TargetAddr::Ip("0.0.0.0:53000".parse().unwrap()), client_ip);
        assert_eq!(endpoint, Some("127.0.0.1:53000".parse().unwrap()));
    }

    #[test]
    fn requested_udp_endpoint_maps_mapped_unspecified_to_client_ip() {
        let client_ip = "127.0.0.1".parse().unwrap();
        let mapped_unspecified: SocketAddr = "[::ffff:0.0.0.0]:53000".parse().unwrap();
        let endpoint = requested_udp_endpoint(&TargetAddr::Ip(mapped_unspecified), client_ip);
        assert_eq!(endpoint, Some("127.0.0.1:53000".parse().unwrap()));

        let mapped_client: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(
            requested_udp_endpoint(&TargetAddr::Ip(mapped_unspecified), mapped_client),
            Some("127.0.0.1:53000".parse().unwrap())
        );
    }

    #[test]
    fn udp_client_facing_bind_ip_rejects_cross_family_proxy() {
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(udp_client_facing_bind_ip(v4, v4), Some(v4));
        assert_eq!(udp_client_facing_bind_ip(v6, v6), Some(v6));
        assert_eq!(
            udp_client_facing_bind_ip("::ffff:127.0.0.1".parse().unwrap(), v4),
            Some(v4)
        );
        assert_eq!(udp_client_facing_bind_ip(v6, v4), None);
        assert_eq!(udp_client_facing_bind_ip(v4, v6), None);
    }

    #[test]
    fn requested_udp_endpoint_locks_mapped_client_to_canonical_ip() {
        // On a dual-stack listener a v4 client appears as `::ffff:a.b.c.d`, while
        // its ASSOCIATE request carries the plain-IPv4 DST.ADDR. The lock must be
        // set (not dropped to first-datagram-wins) and stored as canonical IPv4,
        // matching the AF_INET relay socket `bind_udp_in_range` creates from a
        // mapped local — a mapped IPv6 endpoint is not sendable on that socket.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let want = Some("127.0.0.1:53000".parse().unwrap());
        assert_eq!(
            requested_udp_endpoint(&TargetAddr::Ip("127.0.0.1:53000".parse().unwrap()), mapped),
            want
        );
        // Unspecified DST.ADDR likewise locks to the canonical client address.
        assert_eq!(
            requested_udp_endpoint(&TargetAddr::Ip("0.0.0.0:53000".parse().unwrap()), mapped),
            want
        );
        // A genuinely different host is still rejected after canonicalisation.
        assert_eq!(
            requested_udp_endpoint(&TargetAddr::Ip("127.0.0.2:53000".parse().unwrap()), mapped),
            None
        );
    }

    #[test]
    fn advertise_ip_for_family_matches_canonical_family() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();

        // IPv4 relay → the IPv4 candidate; IPv6 relay → the IPv6 candidate.
        assert_eq!(
            advertise_ip_for_family(&[v4, v6], "10.0.0.1".parse().unwrap()),
            Some(v4)
        );
        assert_eq!(
            advertise_ip_for_family(&[v4, v6], "::1".parse().unwrap()),
            Some(v6)
        );

        // A dual-stack relay reports an IPv4 client as an IPv4-mapped IPv6 address;
        // it must still match the IPv4 candidate (the NAT case), so the reply
        // becomes a plain IPv4 address.
        assert_eq!(
            advertise_ip_for_family(&[v4, v6], "::ffff:10.0.0.1".parse().unwrap()),
            Some(v4)
        );

        // No candidate for the family (and the empty case) → fall back.
        assert_eq!(advertise_ip_for_family(&[v4], "::1".parse().unwrap()), None);
        assert_eq!(
            advertise_ip_for_family(&[], "10.0.0.1".parse().unwrap()),
            None
        );
    }

    #[test]
    fn requested_udp_endpoint_ignores_mismatched_or_zero_endpoint() {
        let client_ip = "127.0.0.1".parse().unwrap();
        assert_eq!(
            requested_udp_endpoint(
                &TargetAddr::Ip("127.0.0.2:53000".parse().unwrap()),
                client_ip
            ),
            None
        );
        assert_eq!(
            requested_udp_endpoint(&TargetAddr::Ip("127.0.0.1:0".parse().unwrap()), client_ip),
            None
        );
    }

    #[tokio::test]
    async fn connect_remote_times_out_to_blackhole() {
        // 10.255.255.1 is non-routable in most test environments; a tiny
        // timeout guarantees the timeout branch is exercised quickly.
        let target: SocketAddr = "10.255.255.1:9".parse().unwrap();
        let res = connect_remote(
            target,
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            std::time::Duration::from_millis(150),
        )
        .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn bind_udp_in_range_respects_the_configured_range() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // No range -> an ephemeral bind still succeeds (historical default).
        let any = bind_udp_in_range(ip, None).await.unwrap();
        assert!(any.local_addr().unwrap().port() > 0);

        // With a range, the bound port falls inside it.
        let range = PortRange {
            min: 40000,
            max: 40063,
        };
        let sock = bind_udp_in_range(ip, Some(range)).await.unwrap();
        let port = sock.local_addr().unwrap().port();
        assert!(
            range.contains(port),
            "bound port {port} is outside {}-{}",
            range.min,
            range.max
        );

        // A fully-occupied (single-port) range reports exhaustion as AddrInUse
        // rather than panicking or returning an out-of-range port.
        let occupied = UdpSocket::bind((ip, 0)).await.unwrap();
        let taken = occupied.local_addr().unwrap().port();
        let err = bind_udp_in_range(
            ip,
            Some(PortRange {
                min: taken,
                max: taken,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn bind_udp_in_range_canonicalises_ipv4_mapped_so_v4_clients_can_reach_it() {
        // Binding the mapped form (`::ffff:127.0.0.1`) as AF_INET6 is what Darwin
        // cannot receive IPv4 UDP on. The helper must land on AF_INET instead.
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let relay = bind_udp_in_range(mapped, None).await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        assert!(
            relay_addr.is_ipv4(),
            "IPv4-mapped bind must land on AF_INET, got {relay_addr}"
        );
        assert_eq!(relay_addr.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"ping", relay_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, src) = tokio::time::timeout(Duration::from_secs(1), relay.recv_from(&mut buf))
            .await
            .expect("IPv4 datagram must reach a relay bound from an IPv4-mapped local")
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(
            src.ip().to_canonical(),
            client.local_addr().unwrap().ip().to_canonical()
        );
    }

    #[tokio::test]
    async fn bind_outbound_udp_canonicalises_mapped_external() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let (socket, dual) = bind_outbound_udp(mapped).await.unwrap();
        assert!(!dual, "a concrete mapped IPv4 external is not dual-stack");
        let addr = socket.local_addr().unwrap();
        assert!(
            addr.is_ipv4(),
            "mapped external must bind AF_INET, got {addr}"
        );
        assert_eq!(addr.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn connect_remote_canonicalises_mapped_external_source() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let client = connect_remote(dest, mapped, Duration::from_secs(2))
            .await
            .expect("mapped external must bind as IPv4 and connect");
        let (_stream, peer) = accept.await.unwrap();
        assert!(
            peer.is_ipv4(),
            "remote must observe a native IPv4 source, got {peer}"
        );
        assert_eq!(peer.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        drop(client);
    }

    #[test]
    fn scan_start_offset_survives_a_coarse_clock() {
        // A coarse clock makes subsec_nanos a multiple of its resolution; pick a
        // span that divides it, so the time seed alone would always yield 0.
        let coarse_nanos = 5_000_000; // 5 ms, a multiple of a 1 ms tick
        let span = 100;
        assert_eq!(coarse_nanos % span, 0, "precondition: the degenerate case");

        // The XORed counter perturbs successive offsets so they are not all 0,
        // and every offset stays within the range.
        let offsets: Vec<u32> = (0..4)
            .map(|count| scan_start_offset(coarse_nanos, count, span))
            .collect();
        assert!(
            offsets.iter().any(|&o| o != 0),
            "counter failed to perturb the offset: {offsets:?}"
        );
        assert!(offsets.iter().all(|&o| o < span));
    }
}
