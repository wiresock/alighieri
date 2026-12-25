# Changelog

All notable changes to Alighieri are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.1] - 2026-12-25

### Security

- **TLS relays could stall.** The relay never flushed the client-side TLS
  stream after forwarding data, so the tail of a response could sit in the TLS
  buffer until more data arrived or the connection closed. Interactive and
  request/response protocols over `tls.*` listeners could hang. Every forwarded
  chunk is now flushed.
- **`0.0.0.0` and `::` are refused as destinations.** On Linux and macOS a
  connection to the unspecified address reaches the proxy host's own loopback
  services, which bypassed a `dns.deny: loopback` policy and `block` rules
  written for `127.0.0.0/8`. CONNECT and UDP to the unspecified address are now
  always refused, whatever `dns.deny` says.
- **`ratelimit.authfailurerate` could be bypassed with parallel connections.**
  The limit was only checked when a connection was accepted, so a client could
  open many connections first and try one password on each. A credential check
  now reserves its place against the limit before it runs. Each client address
  is also limited to 3 userlist password checks in progress at once, one fewer
  than there are workers, or 16 `auth.command` runs out of 64 (further ones
  wait, except logins answered from the credential cache), so one client can no
  longer occupy every worker and lock out everyone else's logins.
- **Log forging through usernames.** A username containing a newline or
  `key=value` text was written to the log unescaped and could fake log records
  or fields. Such values are now quoted and escaped.
- **Rule forms that silently failed open are now errors** (see *Changed*).
- **`clientmethod: none` after `socksmethod: username` switched authentication
  off**, because both set the same list and the later line won. This is the
  usual pair in a configuration migrated from Dante. `socksmethod` now decides
  in either order; `clientmethod` is used only when `socksmethod` is absent.
- **Argon2 cost parameters in the userlist are bounded** (at most 1 GiB of
  memory, 64 iterations, 16 lanes). A hash with extreme parameters could make a
  single login attempt exhaust memory.
- **DNS oracle for clients with no access.** A destination name was resolved
  before the rules were consulted, so a client that no rule allows to connect
  anywhere could still make the proxy resolve names and tell from the reply
  which exist. A CONNECT request that no rule could allow is now refused before
  any lookup.
- **Configuration wizard:** it now only answers requests addressed to its own
  loopback URL and refuses form submissions a browser attributes to another
  site, closing DNS-rebinding and cross-site requests. It saves at most once
  per run, replaces an existing file only if that file is empty, is the path it
  was started for or is recognisably an Alighieri configuration, and requires
  the trusted client range to be exactly one network (extra text was written into
  the generated rule and could widen it). One silent connection no longer
  blocks the wizard for everyone else.
- **Windows service data directory ownership is verified.** Hardening applied a
  protected ACL but did not check that ownership had actually been taken. A
  standard user who created the directory first stayed its owner and could
  rewrite the ACL, edit the configuration or userlist, and so run code as the
  service account. Installation now fails unless every hardened path is owned
  by Administrators, SYSTEM or the installing account. Known limit: a data
  directory that already exists is still adopted and re-secured in place, and
  Windows does not revoke handles that were opened before its owner and ACL
  changed. If a standard user may have created the directory before the first
  install, remove or rename it and let the installer create it.
- **Windows service control handler use-after-free.** A control delivered after
  the first stop request (a second stop, or a reload queued behind it) ran on
  freed memory. The handler no longer owns any state.
- Added `SECURITY.md` with how to report a vulnerability.

### Fixed

- A relay that ended with an error reported zero bytes; the bytes forwarded
  before the error are now counted in metrics and plugin statistics. (A plugin
  that takes over the relay still reports none on error.)
- A plain TCP peer that accepted data slowly but steadily could be cut off by
  `iotimeout` in the middle of a large write. (A TLS client is still measured
  per 32 KiB chunk.)
- Logging to a closed pipe or terminal (`alighieri | head`, a dead log
  collector) aborted the process. Write failures on the console are now
  ignored.
- A failed log rotation (for example a read-only or full directory) stopped all
  further logging and retried on every record. Logging now continues in the
  current file and rotation is retried once a minute. A rotation interrupted
  part-way no longer deletes the oldest log to make room that already exists.
- Connections that arrived during the shutdown drain were accepted by the
  kernel and left hanging until the process exited; they are now closed at
  once.
- Shutdown could hang forever when a reload was blocked reading the userlist.
  Process exit is now bounded, and a userlist that is not a regular file (such
  as a named pipe) is refused instead of blocking.
- A peer that disappeared without closing its connection held a connection slot
  indefinitely under the default `iotimeout: 0`. TCP keepalive is now enabled
  on client and outbound connections (first probe after 2 minutes idle).
- An unknown SOCKS command is answered with reply `0x07` (command not
  supported) instead of a silent close.
- The metrics endpoint did not answer a request without header fields.
- A userlist or configuration file starting with a UTF-8 byte order mark
  (written by some Windows editors) lost its first entry or failed to parse.
- ANSI colour codes were written to pipes and redirected output; colour is now
  used only when every console sink is a terminal and `NO_COLOR` is unset.
- Plugins: `on_flow_end` was sent to plugins whose `on_flow` never ran because
  an earlier plugin denied the flow. It now reaches only plugins that saw the
  flow begin, and a plugin that never returns from it no longer holds the
  connection open.
- RDP transport: the remote agent now aborts a pending resolve or connect as
  soon as the client cancels it. Previously cancelled requests to a
  slow-resolving name or unreachable address kept their agent slots for up to
  30 seconds, and enough of them (128) made unrelated connections fail. Requires the updated
  `alighieri-rdp-agent.exe` on the remote machine. Known limit: an operating
  system name lookup that has already started cannot be interrupted and keeps
  one of the agent's 128 DNS worker slots until it returns, so a resolver that
  hangs can still delay other hostname lookups. Connections to IP addresses
  and to names that are already resolved are not affected.
- RDP transport: `dns.tryall` now tries the remaining resolved addresses after
  one of them times out, as direct egress does.
- RDP transport: a request arriving at the stream limit while a cancelled
  stream awaits acknowledgement now waits for the slot instead of failing.
- Windows service: the first stop request now reports `STOP_PENDING` at once,
  with a wait hint that covers `shutdown.draintimeout`, so the Service Control
  Manager no longer treats a long drain as a hang or delivers further controls.
- Windows service: when the server failed on its own, the service thread never
  finished, so the last log records were not flushed. The thread now finishes.
  The flush still runs after the service reports `STOPPED`, so it can race the
  process exit and the very last records may occasionally be lost.
- Configuration wizard: an IPv6 listen address or trusted range produced a
  configuration whose IPv4-only rules denied every IPv6 client; these are now
  rejected with an explanation (use `0.0.0.0`, or add IPv6 rules by hand). Userlist and log paths from an imported configuration are no
  longer moved next to a new output path.
- `scripts/alighieri.sh` could not recover an interrupted unit migration where
  `/run` is mounted `noexec`; the recovery helper is now staged in a private
  directory under a root-controlled location that permits execution.
- `scripts/alighieri.sh install` and `upgrade` reported success without
  checking the service. They now confirm it stays active after the restart
  (about 3 seconds) and otherwise fail with a pointer to `systemctl status`
  and `journalctl`.
- `scripts/alighieri.sh` installed a `target/release/alighieri` older than the
  sources it was run from; it now rebuilds in that case. `--no-restart` outside
  `upgrade` and `--no-start` outside `install` are rejected instead of ignored.
- `scripts/macos-daemon.sh` waits for launchd to finish unloading the job
  after `bootout` before replacing files or starting it again, removing
  intermittent "service already loaded" and "Input/output error" failures. It
  also removes an install lock left behind by a killed run, and its self-test
  can no longer write to `/Library/LaunchDaemons` (it refuses to run as root).

### Changed

- **Configurations that were accepted but did not mean what they said now fail
  to load.** Run `alighieri --check <config>` before upgrading:
  - a directive given twice in one rule (the last one silently won, so a
    second `from:` replaced the first);
  - `method`, `command` or `protocol` in a `client` rule (they were ignored,
    so the rule matched more than written);
  - `clientmethod: username` next to a `socksmethod` that allows `none` (only
    one of the two can take effect, and `socksmethod` does);
  - a `#` in the middle of a value, such as `logfile: /var/log/a#1.log`
    (everything after it was dropped as a comment); a comment must start the
    line or follow whitespace;
  - an unknown value after `log:` in a rule (a misspelt directive on the same
    line was swallowed as a log value);
  - a rule hostname whose last label is all digits, such as `10.0.0.300`
    (a mistyped IP address was treated as a hostname that never matches).
- On Unix the soft open-file limit is raised at start-up to at least 65536,
  or more if `maxconnections` needs it (each connection needs up to three
  descriptors), up to the hard limit, with a warning if that is still too low.
  Previously the default limit of 1024 was exhausted at about half of the
  default `maxconnections`, or a third for UDP associations.
- The generated systemd unit sets `LimitNOFILE=65536:524288` and the macOS
  LaunchDaemon sets a soft `NumberOfFiles` limit of 65536. Existing Linux
  installs pick this up by re-running `scripts/alighieri.sh install`; `upgrade`
  warns when the installed unit's hard limit is below 65536.
- Release archives record uid/gid 0 instead of the build runner's identity.
- CI: the crates.io publish job no longer compiles the package (verification
  moved to a job that cannot request the publishing token), the container
  workflow grants `packages: write` to the image job only, and the audit
  workflow also audits `tools/rdp-bindings/Cargo.lock`.
- `scripts/macos-daemon.sh` uses a fixed system `PATH` when run as root on
  macOS, so tools are not resolved from user-writable directories kept by
  `sudo`.
- Updated locked Rust dependencies (`libc` 0.2.192, `tracing-subscriber` 0.3.24).
- Refreshed CI and release actions (`taiki-e/install-action` 2.91.5, `Swatinem/rust-cache`, `softprops/action-gh-release` 3.1.0) and the Rust 1.100 container builder image.

## [0.9.0] - 2026-12-16

### Security

- Updated the locked `serde_json` to 1.0.157 to resolve
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html),
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html)
  and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html)
  (unvalidated raw values, a nesting-limit bypass that can overflow the stack,
  and a non-UTF-8 error message). Alighieri's own code only serializes JSON;
  the JSON parser is reached through the ACME client, which parses responses
  from the ACME service, and through the JSON log formatter.

### Changed

- The Windows RDP transport now uses `windows-core` 0.101 with bindings
  regenerated by `windows-bindgen` 0.102 (still from the pinned Win32 metadata).
  The new generator emits raw Win32 handle and pointer types, so the transport's
  call sites were adapted. Because `windows-core` 0.101 requires COM
  implementations to be `Send + Sync`, the DVC plugin now retains the mstsc
  listener and channel manager through agile references. The generator has
  since moved to `windows-bindgen` 0.104, which produces identical bindings.
- Building the `rdp` feature on Windows no longer needs Rust 1.95: it now
  shares the Rust 1.88 minimum of the default build.
- `alighieri::rdp::windows::registration::PLUGIN_CLSID` (Windows, `rdp`) is
  now a `windows_core` 0.101 `GUID`; library users comparing it with a
  `windows_core` 0.100 `GUID` must upgrade.
- The Windows build's direct `windows-sys` dependency moved from 0.61 to 0.101,
  the release line that `windows-core` is on.
- Updated locked Rust dependencies, including Tokio 1.54.2, socket2 0.6.7, and
  rustls-pki-types 1.16.0, and replaced the yanked pin-project-lite 0.2.17,
  while retaining Rust 1.88 compatibility.
- Refreshed CI and release actions and the Rust 1.100 container builder image.

### Fixed

- `scripts/macos-daemon.sh` no longer relies on `mkdir` failing for an existing
  directory to take its install lock. Some `mkdir` implementations (uutils
  coreutils, the default on recent Ubuntu releases and on GitHub's
  `ubuntu-latest` runners) report success to a caller that loses a creation
  race, which let two concurrent runs hold the lock at once and made the
  concurrent-provision self-test flaky in CI. The lock is now claimed with an
  exclusive create of an owner file inside the lock directory. The system
  `/bin/mkdir` on macOS was not affected.
- Kept Clippy clean on Rust 1.100, which marks `std::process::ExitCode` as
  `#[must_use]`, and ShellCheck clean on releases that report SC2329, without
  changing behaviour.

## [0.8.0] - 2026-11-12

### Security

- Updated the locked `event-listener` to 5.4.2 and `rustix` to 1.1.6 to
  resolve unsoundness advisories
  [RUSTSEC-2026-0221](https://rustsec.org/advisories/RUSTSEC-2026-0221.html)
  and [RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486.html).
  Both crates are reached through the ACME client's async runtime.

### Changed

- The Windows RDP transport now uses `windows-core` 0.100 with Win32/COM
  bindings generated by `windows-bindgen` 0.100, replacing the `windows` crate
  (which has no 0.100 release). The generator and its pinned Win32 metadata
  live in `tools/rdp-bindings` and `scripts/generate-rdp-bindings.sh`.
- Building the `rdp` feature on Windows now requires Rust 1.95 or newer. The
  default build and the other features keep the Rust 1.88 minimum.
- `alighieri::rdp::windows::registration::PLUGIN_CLSID` (Windows, `rdp`) is
  now a `windows_core` 0.100 `GUID`; library users comparing it with a
  `windows` 0.62 `GUID` must convert or upgrade.
- Updated locked Rust dependencies, including Tokio 1.54.1 and libc 0.2.191,
  while retaining Rust 1.88 compatibility for the default build.
- Refreshed CI and release actions and the Rust 1.99 container builder image.
- The development Homebrew formula instructions now trust the local tap, as
  current Homebrew requires.

## [0.7.3] - 2026-10-21

### Security

- Updated the locked `rustls-webpki` to 0.103.16 and `webpki-roots` to 1.0.10
  to reject distrusted emSign intermediates (CVE-2026-111943,
  [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html)
  and [RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381.html)).
  These dependencies verify TLS connections to ACME services during
  certificate issuance and renewal.

## [0.7.2] - 2026-10-19

### Changed

- Updated the Windows RDP transport to `windows` and `windows-core` 0.62,
  moved together so both share one copy of the COM interface traits.
- Updated locked Rust dependencies, including serde_json, Tokio, and
  zeroize, while retaining Rust 1.88 compatibility.
- Refreshed CI and release actions, the Rust container builder (1.99), and
  the distroless Debian 12 runtime image.

### Fixed

- The configuration wizard now closes gracefully after rejecting a request
  (timed out, oversized, or truncated), so the client receives the error
  response instead of a connection reset.
- Removed intermittent failures in the management CLI and wizard timeout
  tests.

### Security

- Updated the locked rustls to 0.23.46 to address RUSTSEC-2026-0346,
  RUSTSEC-2026-0347, RUSTSEC-2026-0348, and RUSTSEC-2026-0349.

## [0.7.1] - 2026-10-13

### Added

- Stable Homebrew installs from the official WireSock tap:
  `brew install wiresock/tap/alighieri` builds the tagged release source.
  The in-repository formula remains a head-only development formula.

### Changed

- Updated locked Rust dependencies, including Tokio, Serde, tokio-rustls,
  rustls-acme, and async-trait, while retaining Rust 1.88 compatibility.
- Refreshed CI and release actions, the Rust container builder, and the
  distroless Debian 12 runtime image.

### Fixed

- Kept Clippy clean on newer Rust toolchains without changing atomic
  operations or raising the minimum supported Rust version above 1.88.
- Corrected the macOS release archive filenames in installation examples.

## [0.7.0] - 2026-09-24

### Added

- macOS is a first-class console platform: CI runs the full test and Clippy
  matrix on Apple Silicon, Intel Darwin is cross-built, and release archives
  ship `aarch64-apple-darwin` and `x86_64-apple-darwin` unsigned console
  binaries with a per-user LaunchAgent template and a dedicated-user
  LaunchDaemon provisioned by `scripts/macos-daemon.sh`. Intel Darwin
  binaries target macOS 10.14+; Apple Silicon binaries require macOS 11.0+.
  The public LaunchDaemon tree is `/opt/alighieri` (outside Homebrew). The
  Linux systemd installer and Windows RDP helpers stay off those archives.
- GitHub releases now attach a `SHA256SUMS` manifest covering every archive.
  Verify the downloaded archive's single matching entry (not the whole
  manifest, which lists every platform) before clearing Gatekeeper
  quarantine.
- An in-repository Homebrew formula (`Formula/alighieri.rb`) is head-only.
  `brew install --HEAD` builds GitHub main; a plain `brew install` refuses
  rather than falling back to an older tag. `brew services` runs a per-user
  service. This is not a Homebrew/core submission or a WireSock tap.

### Changed

- Unix rotating logfiles are created mode 0600, opened with `O_NOFOLLOW`,
  and refused when the path is a symlink or a non-regular file (for example
  a FIFO). Operators who previously pointed `logfile` at a symlink must
  log to a regular file instead.

### Fixed

- rustls is updated to 0.23.45 (RUSTSEC-2026-0285).
- UDP ASSOCIATE on a dual-stack `[::]` listener now binds the client-facing
  relay socket on the canonical IPv4 address rather than `::ffff:a.b.c.d`.
  Darwin does not deliver IPv4 UDP to an AF_INET6 socket bound to a mapped
  address, so IPv4 clients previously timed out after a successful associate.
- IPv4-mapped `external` addresses are canonicalised to native IPv4 so TCP
  source binds and UDP outbound sockets use the configured address.
- Mapped unspecified UDP ASSOCIATE destinations (`::ffff:0.0.0.0`) now lock
  to the authenticated client IP and requested port.
- UDP ASSOCIATE fails closed when PROXY protocol advertises a client address
  family that does not match the physical listening socket.
- Plugin `AssociateCtx::relay_addr` is the BND address already sent to the
  client, including `udp.advertise`. `ClientDatagrams::local_addr()` remains
  the physical bound address.

## [0.6.0] - 2026-09-08

### Added

- An optional Windows `rdp` feature adds TCP CONNECT egress through an existing
  Microsoft Remote Desktop Dynamic Virtual Channel. Windows distributions now
  include a per-user COM LocalServer transport helper and an interactive remote
  agent; SOCKS policy and remote-DNS candidate authorization remain local, and
  the bounded multiplexed protocol supports IPv4, IPv6, concurrent streams,
  half-close, flow control, and clean generation reset after RDP reconnects.

### Changed

- SOCKS5 request handling now returns RFC 1928 reply `0x08` (`AddressTypeNotSupported`)
  when encountering an unsupported address type (ATYP) instead of closing the
  connection abruptly.
- Host-unreachable connect errors now report RFC 1928 reply `0x04` (`HostUnreachable`)
  instead of generic `0x03` (`NetworkUnreachable`).

## [0.5.3] - 2026-08-31

### Added

- A versioned, machine-readable local management CLI now provides capability
  discovery and JSON user add/delete/list/verify operations, with stable
  protocol-1 error codes, bounded password input through stdin, idempotent
  deletion, and include-aware effective-userlist targeting through
  `--config`. The interface is intended for invocation over an existing SSH
  connection and opens no management listener or resident agent.

### Changed

- The public TLS wizard now renders a native `Resolve-DnsName` A-record check on
  Windows while retaining `dig` guidance on Linux.

### Fixed

- Legacy systemd-unit migration now uses a version-matched, narrowly scoped
  Linux companion for exact-path hard links and kernel-atomic no-replace
  renames and exchanges, closing pathname replacement races during unit
  publication and rollback without executing an operator-selected service
  binary as root.
- Privileged Linux status checks no longer execute the installed binary as root,
  and failed `--version` commands can no longer contribute plausible output.
- Legacy systemd-unit migration now serializes mutating helper invocations,
  detects concurrent pathname replacements and observed in-place edits before
  rollback publication, journals enough state to recover after an untrappable
  process interruption, and retains the exact pre-migration unit for explicit
  release rollback.
- Privilege-dropped and direct source builds no longer inherit the privileged
  lifecycle-lock descriptor into Cargo, build scripts, or proc macros.
- Binary installation now pins the staged inode on an open descriptor and
  verifies the exact destination before committing its systemd-unit transaction;
  crash-recoverable legacy migrations also journal an exact hard-link witness.
  A raced directory can no longer turn a failed move into a false commit.
- Management password input now bypasses Rust's process-global stdin buffer and
  reads directly into bounded zeroizing storage on supported platforms.

## [0.5.2] - 2026-08-30

### Changed

- The Linux release-archive helper now selects its bundled, version-matched
  `alighieri` binary automatically, so normal install and upgrade commands no
  longer need `--binary ./alighieri`; an explicit `--binary PATH` still wins.
- Linux `upgrade` now recognizes exact, unmodified systemd units generated by
  Alighieri 0.1.0 through 0.4.0 and migrates them transactionally to the current
  hardened unit while preserving the existing configuration.
- Linux deployment status now reports the installed Alighieri version.

### Fixed

- During `upgrade`, customized systemd units and drop-ins are never migrated or
  overwritten; incompatible effective settings still fail closed, with
  accurate inspection and recovery guidance instead of assuming a drop-in
  caused every mismatch.
- Re-running the Linux installer no longer prints first-user bootstrap commands
  when the configured userlist already exists and passed validation.

## [0.5.1] - 2026-08-30

### Changed

- The public TLS wizard completion page and documentation now lead with the
  ProxiFyre 2.5+ Windows GUI instead of requiring manual `app-config.json`
  editing.
- Manual ProxiFyre JSON configuration remains available as a collapsed
  advanced option.
- Remote VPS documentation now explains how to access the loopback-only wizard
  through SSH port forwarding.
- Public TLS prerequisites now clarify Cloudflare DNS-only operation and the
  IPv4/AAAA limitations of the ready-made profile.

## [0.5.0] - 2026-08-30

### Added

- The configuration wizard now includes a **Public SOCKS5-over-TLS
  (ProxiFyre)** profile with username-only authentication, automatic ACME
  certificates, optional fixed-range UDP relay support, loss-aware import, and
  deployment guidance. A matching reviewed configuration is available under
  `doc/templates/`.
- The Linux service installer accepts `--no-start` to prepare a hardened
  installation without enabling or starting it, allowing authenticated public
  profiles to create their userlist before first launch.

### Changed

- The Linux lifecycle helper no longer downloads or builds a mutable `main`
  branch when run outside a checkout. Linux release archives now bundle the
  version-matched helper and default config; standalone-helper users should
  migrate to an extracted release archive or a source checkout.
- Public-profile import now requires an ACL and authentication backend that the
  wizard can represent without broadening access, and the Linux installer
  accepts an explicit install-only `--config` path for intentional unit updates.

## [0.4.0] - 2026-07-23

### Added

- Alighieri is now packaged for crates.io, so the stock server can be installed
  with `cargo install alighieri --locked` and custom hosts can depend on the
  library through Cargo.
- A feature-gated plugin SDK (`plugins`, off by default) now provides an
  in-process control plane and typed TCP/UDP data-plane hooks. Plugins can
  allow, deny, and tag admitted TCP flows; claim a TCP relay; inspect or drop
  individual UDP datagrams; receive best-effort TCP flow-completion statistics;
  or take over a complete UDP association through invariant-preserving facades.
- `PluginHost` supplies deterministic composition: the first flow denial, first
  TCP or UDP-association owner, and any UDP datagram drop win, while tags and
  end-of-flow notifications are accumulated in registration order.
- `Server::with_plugins` registers an ordered, statically linked plugin set
  before the server starts. The stock Alighieri binary does not load dynamic
  plugins, and builds without the `plugins` feature retain the existing fast
  path and dependency set.
- Plugin relay helpers now include bounded, non-destructive TCP peeking,
  pass-through TCP splicing, generic inspected-stream relaying, and transparent
  UDP-association splicing. Public constructors let external plugin crates build
  SDK contexts and loopback-backed data-plane facades in their own tests.
- CI now builds, lints, and tests the plugin-enabled configuration on Linux,
  Windows, and the declared minimum Rust version, in addition to the default
  feature set.

### Changed

- The supported Rust library surface is now deliberately limited to
  configuration, crate errors, server lifecycle/runtime helpers, and the
  feature-gated plugin SDK. Engine, protocol, relay, platform, and CLI support
  internals are no longer part of the documented compatibility contract.
- Public configuration and SDK vocabulary is additive-safe through
  non-exhaustive or opaque types. Plugin-facing client streams, throttling, and
  UDP association capabilities use SDK-owned wrappers rather than exposing
  engine implementation types.
- Plugin lifecycle pairing is hardened: once a TCP flow reaches `on_flow`,
  `on_flow_end` is attempted for denials, timeouts, relay/interceptor failures,
  and target/setup failures. Control-plane hooks are bounded by the handshake
  timeout and fail closed.
- TCP peeking is capped at 16 KiB, handles zero-capacity reads correctly, and
  reclaims consumed prefix storage. UDP association takeover uses structured
  concurrency so cancellation closes both relay legs without orphaned tasks.
- Shared UDP client validation was factored into reusable primitives without
  changing the stock relay's endpoint locking, SOCKS framing, fragment,
  destination-policy, contacted-remote, shaping, or idle-timeout guarantees.
- Dependencies and pinned CI/container inputs were refreshed, including
  `anyhow`, `rustls-pki-types`, `socket2`, the Rust and distroless images,
  `taiki-e/install-action`, and the Docker build/metadata actions.

## [0.3.1] - 2026-06-28

### Added

- `udp.advertise`: advertise a public host (IP or hostname) as the UDP ASSOCIATE
  reply `BND.ADDR` instead of the locally-bound relay address, so a client that
  reaches the proxy through NAT (or via a different public address than it binds
  on locally) is told an address it can actually send datagrams to. The real
  bound relay port is kept; an IP is advertised directly and a hostname is
  resolved per association through the async resolver (bounded by `dns.timeout`
  and coalesced, and cached when `dns.cachettl` is set — config load does no
  DNS). The advertised address matches the
  client's connection family (IPv4/IPv6), falling back to the bound address (with
  a warning) when the hostname cannot be resolved or has no address for the
  family. Pairs with `udp.portrange` for a stable NAT port-forward.

### Fixed

- SOCKS5 domain destinations are now validated when parsed (for both TCP requests
  and UDP datagrams): a name containing a control or whitespace character (CR, LF,
  NUL, the Unicode C1 controls and line/paragraph separators, spaces, ...) or a
  structurally invalid label (empty, or longer than the DNS 63-byte limit) is
  rejected. Previously any UTF-8 was accepted and used raw, so such a character in
  a domain could break or forge lines in a text log (the destination is logged) or
  be passed verbatim to the resolver. A single trailing dot (absolute name) and
  IDN/underscore labels are still accepted.
- The same hostname validation now also applies at config load to the
  `udp.advertise` host and every `tls.acme.domains` entry, so a malformed name
  (empty label, root-only `.`, over-63-byte label, control/whitespace, or a total
  over the 253-byte DNS limit) fails `--check` instead of silently failing to
  resolve and falling back at runtime, or being handed to the ACME stack.
- `tls.acme.domains` entries are additionally rejected at `--check` when they have
  a shape a public CA clearly cannot issue for via TLS-ALPN-01: each must be a
  multi-label DNS name — not an IP address, a single-label/local name like
  `localhost`, or a special-use TLD (`.local`, `.test`, `.invalid`, `.localhost`,
  `.example`, `.internal`, `.arpa`, `.onion`, `.alt`) — with ASCII LDH labels only
  (no wildcards — those need DNS-01 — no underscores, and no raw Unicode; supply
  punycode `xn--` for IDN) and no leading/trailing hyphen. A single trailing dot
  (FQDN) is accepted and normalised away. This catches the obvious non-issuable
  cases at config load rather than starting the proxy and only then failing the
  ACME order; actual TLD delegation, IDNA validity, and DNS existence/reachability
  remain ACME's checks at issuance.
- The Windows installer now restricts the ACL on its `ProgramData\Alighieri` data
  directory at install time, so a standard user can no longer write the config or
  userlist the privileged service loads (a local privilege-escalation surface) or
  read the userlist's secrets. The protected DACL grants Full Control to SYSTEM
  and Administrators and Modify to the `LocalService` account the service runs as;
  previously the directory inherited `ProgramData`'s permissions, which can be
  standard-user-writable. The install fails closed: if the directory cannot be
  secured (for example a standard user pre-created it with a DACL the installer
  cannot rewrite, or planted a symlink/junction there), installation aborts with
  an error rather than proceeding with an unsecured data directory.
- `shutdown.draintimeout: 0` now logs a warning (rather than an info line) when
  it severs in-flight connections at shutdown, and the README and `--check`
  metadata clarify that `0` cuts immediately — the most aggressive setting, not
  an "unlimited" drain. Avoids the footgun of setting `0` expecting "no deadline"
  and silently cutting long-lived relays on every restart.
- The external auth verifier (`auth.command`) now rejects credentials containing
  a carriage return, matching the existing line-feed and NUL rejection (and the
  userlist path's CR/LF rejection). A client-supplied `\r` could otherwise desync
  the two-line `username\npassword\n` stdin framing for a verifier that splits on
  CRLF.
- The DNS deny categories now also catch IPv4-in-IPv6 forms and special-use IPv6
  prefixes that previously slipped through (SSRF defense-in-depth). The deprecated
  IPv4-compatible form (`::a.b.c.d`, e.g. `::127.0.0.1`) is folded to its IPv4
  address like the IPv4-mapped form, and the `reserved` category now covers 6to4
  (`2002::/16`), the NAT64 well-known prefix (`64:ff9b::/96`, which can reach
  embedded IPv4 such as `127.0.0.1` via a NAT64 gateway), and the IETF
  protocol-assignments block (`2001::/23`, including Teredo and ORCHIDv2).
- The metrics listener's accept loop now backs off on persistent `accept()`
  failures instead of retrying immediately, mirroring the main listener — so a
  process-wide condition such as file-descriptor exhaustion (`EMFILE`/`ENFILE`)
  can no longer spin a CPU core and flood the log through the metrics endpoint.
- The UDP relay's `recv_from` loop now backs off with a capped exponential delay
  on repeated errors instead of a bare yield, so a socket that returns an error
  on every receive (e.g. a recurring Windows ICMP `ConnectionReset`) can no
  longer pin the relay task to a core.
- A UDP reply that fails to send back to the client is no longer dropped
  silently; it now increments `alighieri_udp_send_failures_total` and logs at
  debug (client address and error), mirroring the outbound direction so the
  failure is diagnosable instead of invisible.
- The accept loop no longer spins on persistent `accept()` failures. Under
  file-descriptor exhaustion (`EMFILE`/`ENFILE`) it previously retried
  immediately — burning CPU and flooding the log while already degraded — and now
  backs off with a capped exponential delay (5 ms doubling to 1 s, reset on the
  next successful accept and interruptible by shutdown). Benign per-connection
  errors (`ECONNABORTED`/`ECONNRESET`/`EINTR`) still retry at once and are not
  counted, and a new `alighieri_accept_failures_total` metric (incremented only
  for the persistent failures) makes the condition observable.
- A UDP ASSOCIATE client that predeclares its source endpoint now keeps the
  source-port lock on a dual-stack listener. The predeclared `DST.ADDR`/`DST.PORT`
  is matched against the client's address canonically, so an IPv4 client that
  appears as an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is no longer
  mismatched against the plain-IPv4 endpoint — which silently relaxed the binding
  to the looser "first datagram from this IP wins". The lock is kept in the
  client's address family so it stays a valid reply target, and the relay
  compares each datagram's source canonically.
- A UDP ASSOCIATE reply to an IPv4 client on a dual-stack (`[::]`) listener now
  carries a plain-IPv4 `BND.ADDR` (`ATYP` 0x01) instead of the IPv4-mapped IPv6
  form (`ATYP` 0x04), which an IPv4-only client could misparse.
- The Linux installer's hardened-path warnings (`tls.acme.cache`, `logfile`) now
  normalise the path lexically — collapsing `.`, `..`, and redundant separators
  in-shell with no `realpath` dependency — before checking it against the
  writable directory, so a traversal path like `/var/log/alighieri/../elsewhere.log`
  no longer looks safe and slips past the warning. The previous `realpath -m`
  approach silently degraded to the raw path (re-opening the gap) on systems
  without GNU coreutils, e.g. busybox.
- The Linux installer parses the `--check --json` summary with escape- and
  key-aware `awk` helpers instead of `sed`/glob. String fields (`acme_cache`,
  `log_file`, `listen`) are read in full and unescaped rather than truncated on an
  escaped quote, and field-presence checks match a real `"key":` rather than the
  key name appearing as another field's value. The `acme` boolean is matched the
  same key-aware way and tolerates JSON whitespace (`"acme": true`), so neither a
  formatting change nor an unusual config path can silently flip the ACME
  capability/warning logic. This avoids a false or missed hardened-unit warning —
  and a mis-derived `CAP_NET_BIND_SERVICE` — on unusual paths or with an older
  binary whose JSON omits a field.
- The Linux installer now warns when `logfile` points outside the writable log
  directory (`/var/log/alighieri`), mirroring the ACME-cache check. The hardened
  unit's `ProtectSystem=strict` makes other paths read-only, so file logging to a
  custom path fails at runtime; `alighieri --check --json` now also reports the
  resolved `log_file` path so the installer can check it.
- The Linux installer now warns when `tls.acme.cache` points outside the service
  StateDirectory (`/var/lib/alighieri`). The hardened unit runs with
  `ProtectSystem=strict`, so a cache elsewhere is read-only and ACME certificate
  issuance/renewal fails at runtime; the installer now surfaces this at install
  time instead. `alighieri --check --json` also reports the resolved `acme_cache`
  path, so the installer (and other tooling) can check it without reparsing the
  config.
- The Windows service CLI now warns when `start`/`reload` falls back to the
  default config because the install marker is absent. A custom-config service
  whose marker was removed would otherwise have the CLI silently validate
  `C:\ProgramData\Alighieri\alighieri.conf` instead of the config the service
  runs; the fallback now prints a warning pointing to a reinstall. (A marker that
  is present but unreadable/empty/relative/symlinked is still an explicit error.)
- The Linux installer (`scripts/alighieri.sh`) now validates the config before
  writing the systemd unit. `install` wrote the unit and restarted even when the
  config was invalid; because the unit's `CAP_NET_BIND_SERVICE` is derived from
  `--check --json` (which yields no capability for an unparseable config), a
  config meant to bind `:443`/ACME got a unit without the capability — so after
  the operator fixed the config, a plain `systemctl restart` still failed.
  `install` now hard-fails on `--check` before writing the unit, mirroring the
  upgrade path's pre-swap validation.
- A TCP relay no longer hangs after one direction errors. The relay waited for
  *both* copy directions to finish even when one returned an I/O error; with
  `iotimeout: 0` (idle timeout disabled) a broken connection whose other half
  stayed open but idle could wait forever and pin a connection permit. An error on
  either direction now tears the relay down immediately (dropping the opposite
  copy), while a clean half-close (EOF) still lets the other direction continue.
- The Windows service CLI now rejects a config marker that holds a relative path
  instead of resolving it against the caller's working directory. New installs
  write an absolute path, but a marker from an older install (before the path was
  absolutised) or a tampered one could make `service start`/`reload` validate a
  different file than the service runs; a relative marker is now an explicit error
  pointing to a reinstall, completing the absolute-path guarantee on the read side.
- A failed Windows service reinstall no longer removes the Event Log source the
  existing installation uses. `install` registers the source before creating the
  service, and a create failure unregistered it on the way out; when the failure
  is `ERROR_SERVICE_EXISTS` (the service is already installed) the source is now
  left in place, so attempting to reinstall over an existing service does not
  break its event logging.
- A failed config-marker write during `install` no longer claims the service may
  still be installed when only the Event Log cleanup failed. The rollback
  uninstalls the just-created service; unregistering the source is now
  best-effort, so a failing `uninstall` means the service *delete* failed (the
  service really remains) rather than a leftover registry key — keeping the
  combined error accurate.
- A Windows service installed with a relative `--config` path now runs the file
  the operator meant. The relative path (validated against the installer's
  current directory) was stored verbatim in the SCM launch arguments and the
  marker, but the service runs under SCM from a different working directory, so it
  resolved a different file — or none — and failed to start or loaded the wrong
  config. `service install` now resolves `--config` to an absolute path before
  validating and storing it.
- The Windows service CLI no longer silently falls back to the default config
  when the install marker is present but unreadable. `installed_config_path`
  swallowed every read error (`read_to_string(...).ok()`), so a permission error
  or an empty/corrupt marker made `service start`/`reload` validate
  `C:\ProgramData\Alighieri\alighieri.conf` instead of the installed config. A
  genuinely absent marker still falls back to the default (legacy/never-installed
  services); an unreadable or empty marker is now an explicit error. The marker is
  also read without following a final-component symlink (rejecting a non-regular
  file), so a reparse point planted in the `ProgramData` directory cannot redirect
  the read — matching the symlink-safe marker write.
- A Windows service `install` whose post-create configuration fails now reports
  when its own rollback fails. The `delete` that cleans up the just-created
  service was best-effort (`let _ = service.delete()`), so if it failed too, an
  AutoStart service could linger — with its config baked into the SCM launch
  arguments but no marker — while the operator was told only that configuration
  failed. The command now returns a combined error noting the service may still
  be installed and to run `service uninstall`, and keeps the event source
  registered when a service survives a failed cleanup. (Mirrors the marker-write
  rollback in `finalize_install`.)
- The Windows service config marker (`service-config-path.txt`) is now written
  crash- and symlink-safely — a fresh, uniquely-named temp file (`create_new`, so
  it cannot follow a symlink/reparse point pre-planted in the `ProgramData`
  directory) is flushed (`sync_all`) and renamed over the marker, instead of a
  direct `std::fs::write` that truncates in place. A crash mid-write could
  otherwise leave a truncated path that makes the next `start`/`reload` validate
  the wrong (or default) config; the rename also replaces a destination link
  rather than writing through it. Matches the userlist/config atomic writes.

## [0.3.0] - 2026-06-24

### Changed

- Shutdown now drains in-flight connections instead of cutting them. On a stop
  signal (Ctrl-C, SIGTERM, or a Windows service `STOP`/`SHUTDOWN`) the accept
  loop stops taking new connections and waits up to `shutdown.draintimeout`
  seconds (default 10, `0` to cut immediately) for the established ones to finish
  on their own, then aborts whatever remains so the process still exits promptly.
  Connection tasks are tracked in a `JoinSet` and the accept loop observes a
  latched shutdown signal, so an idle server exits at once and a busy one is not
  severed mid-transfer. (The Windows service guide and README, which previously
  documented the cut-at-exit behavior, are updated.)
- Alighieri now warns at startup and on reload when the no-authentication
  (`none`) SOCKS method is offered on a non-loopback `internal` listener. `none`
  is offered by default and whenever `socksmethod` lists it (e.g. `username
  none`); combined with permissive `socks`/`client` rules that is an open proxy.
  The warning points to dropping `none` from `socksmethod`, tightening the rules,
  or binding `internal` to loopback. Loopback listeners (including IPv4-mapped)
  are not flagged.
- Concurrent system DNS lookups are now capped (128 per resolver). `getaddrinfo`
  runs on a blocking thread that a timeout cannot cancel, so a DNS outage with
  many unique names could otherwise leave an unbounded number of orphaned blocking
  lookups running and starve Tokio's blocking pool — which also serves userlist
  reads and other blocking work. Lookups beyond the cap now wait for a slot
  (bounded by `dns.timeout`) rather than piling up, and the slot is held until the
  real OS lookup returns, not freed early when a caller times out. Coalesced
  lookups for the same name still share one slot, so normal traffic is unaffected.
- A name whose DNS lookup times out is now briefly remembered (a ~2s backoff), so
  a burst of requests for a wedged name fails fast instead of each starting — and
  waiting `dns.timeout` on — its own uncancellable system lookup. The window is
  short and applies only to timeouts (not to definitive "no such host" answers),
  so a name that recovers is retried within a couple of seconds; it works
  regardless of `dns.cachettl` (positive answer caching can be off).
- The per-client abuse-control map is now capped. A connection spray from many
  distinct source IPs can no longer grow the map — or the periodic prune scan
  that runs under the accept lock — without bound: a new client at the cap evicts
  an idle (non-active) entry to make room. Active states are never evicted, so
  the map can still exceed the cap by the concurrently active set, but that is
  itself bounded by `maxconnections`, so memory and prune cost stay bounded
  regardless of source-IP diversity.
- The userlist is now read and hash-parsed off the runtime worker threads
  (`spawn_blocking`) during startup and reload, so a large userlist on slow
  storage cannot stall a worker.
- `connecttimeout` and `handshaketimeout` now reject `0`. Zero is not "disabled"
  for these — it makes `tokio::time::timeout` expire immediately and fail every
  connection — so it is refused at parse time instead of silently breaking the
  proxy. (`iotimeout`/`udptimeout` still accept `0` to mean a disabled idle
  timeout.)
- Configuration settings now reject trailing tokens instead of silently ignoring
  them: numeric and boolean settings (e.g. `maxconnections`, `dns.tryall`), the
  `internal:`/`metrics.listen:`/`external:` addresses, and single-keyword settings
  (`logformat`, `dns.prefer`, and the `dns.cachettl`/`auth.cachettl`
  `off`/`none`/`disabled` keyword). A typo like `dns.tryall: yes maybe`,
  `logformat: json text`, or `internal: 127.0.0.1 port = 10 80` now fails to parse
  rather than quietly using only the first value.
- A `ratelimit.byterate` rate change now retunes every live per-client throttle
  bucket in place the moment the config reloads, so a client's in-flight flows
  pick up the new rate immediately — the bucket is shared with the client's
  connections, matching the documented "existing flows pick up a new rate." The
  retune previously ran only when a client was next admitted, so a long-lived
  client that did not reconnect kept its old rate until it did. Enabling or
  disabling `byterate` continues to take effect per connection: an in-flight flow
  keeps the bucket (or lack of one) it was admitted with.
- The `Dockerfile` now pins its base images — the `rust:1.88-bookworm` builder and
  the distroless `cc-debian12:nonroot` runtime — by digest rather than by mutable
  tag, so a release rebuild resolves the exact same layers and a moved tag cannot
  swap the base image under a build. A new Dependabot `docker` ecosystem bumps the
  digests (and tags) as the upstreams publish updates.
- A non-loopback `metrics.listen` is now refused at startup unless the new
  `metrics.allowpublic: true` is also set. The metrics endpoint is unauthenticated
  and exposes operational counters and rule labels, so exposing it off loopback
  now requires an explicit opt-in rather than only emitting a warning. Loopback
  binds are unaffected; an unspecified address (e.g. `0.0.0.0`) counts as
  non-loopback. **Breaking** for any deployment that binds metrics to a routable
  address — add `metrics.allowpublic: true` (and keep it behind your own access
  controls).
- The metrics endpoint now answers only `GET` and `HEAD`; any other method gets
  `405 Method Not Allowed` with an `Allow: GET, HEAD` header instead of being
  served the counters. `HEAD` returns the response headers (including the
  `content-length` a `GET` would produce) without a body. Previously every method
  was served `/metrics` regardless of verb.
- The `dns.deny: reserved` category now also covers `192.88.99.0/24` (6to4 relay
  anycast) and `198.18.0.0/15` (benchmarking), IANA special-purpose ranges that
  no other category owns, so a deny meant to block non-routable answers no longer
  lets them through. The exact set `reserved` matches (and which ranges belong to
  the sibling categories instead) is now documented in the README and the code.
- UDP ASSOCIATE reply validation now matches the exact remote `host:port` the
  client contacted by default, not just the host. This blocks a co-located
  attacker on the same destination host but a different port (which matters most
  on shared hosts or loopback). The new `udp.strictreply` option defaults to
  `true`; set it to `false` to relax the match to host-only for servers that
  legitimately answer from a different port (e.g. TFTP). Replies are still matched
  on the canonical IP, so IPv4-mapped answers on a dual-stack socket are
  unaffected.

### Fixed

- Reload footgun warnings now reflect the configuration that is actually in
  effect, not the requested one. The open-proxy (`none` on a non-loopback
  listener) and ACME-vs-`proxyprotocol` warnings were evaluated before the
  restart-only fields (`internal`, `tls`) were restored to their live values, so
  a reload that merely *requested* a loopback `internal` could suppress the
  open-proxy warning even though the public listener stays up until restart. The
  warnings are now evaluated after those fields are preserved, so they describe
  the live listener while still honoring reloadable fields (rules, `socksmethod`,
  `proxyprotocol`).
- The Windows service install is now transactional around its config marker.
  The marker (which `start`/`reload` read to know which config to validate) was
  written after the SCM service was created, so a failed marker write left an
  installed service whose baked-in launch arguments pointed at one config while
  the CLI fell back to validating the default — silently validating a different
  file than the service runs. A failed marker write now rolls the install back.
- `metrics.allowpublic` no longer drifts on reload. The flag is restart-only, but
  reload neither preserved its startup value nor warned when it changed, so
  reloading a config that flipped it left `state.config` claiming a different
  exposure than the still-bound listener — and an operator who set
  `metrics.allowpublic: false` and reloaded got no hint that the public endpoint
  stays up until restart. Reload now preserves the startup value (like
  `metrics.listen`) and warns that a change requires a restart.
- The Windows service manager now runs the same startup validation as
  `Server::bind` and `alighieri check`. `service install`/`start`/`reload`
  previously validated only TLS, so they accepted a config that the service would
  reject the instant it tried to bind (for example public metrics without
  `metrics.allowpublic`); the validation now also calls `validate_startup`, so the
  failure is reported up front.
- UDP request headers now reject a zero-length domain name, matching the TCP
  request parser. `parse_udp_header` accepted `ATYP=DOMAIN` with length 0 and
  produced an empty host that only failed later at DNS resolution; the two parsers
  now treat an empty host as the invalid protocol input it is.
- `config metadata --json` now lists every configuration setting. The table had
  drifted from the parser and omitted `proxyprotocol`, `udp.portrange`,
  `udp.strictreply`, `shutdown.draintimeout`, `dns.timeout`, `auth.command`,
  `metrics.allowpublic`, and the `tls.acme.*` settings, so tools and installers
  reasoning about live-vs-restart settings could be misled. A regression test now
  asserts every name in the table is a real setting key, matches a canonical
  list, and is not duplicated, so the table can no longer drop, mistype, or
  duplicate an entry.
- A stop signal is no longer delayed behind an in-progress configuration reload.
  The reload handler read the config and applied it inline in the select loop, so
  while a reload was running — including a slow or wedged config/userlist read —
  the shutdown signal was not observed. The reload now runs as a future raced
  against shutdown (with the synchronous config read moved to a blocking thread),
  and shutdown takes priority, so stopping the service stays prompt regardless of
  reload I/O.
- The config wizard's import-loss check now also compares each rule's
  `bandwidth:`, so importing a config whose `socks` rules carry a per-rule
  throttle warns that the policy will be dropped instead of discarding it
  silently. The wizard does not model per-rule bandwidth, so regeneration
  removes it; the rule comparison previously ignored `bandwidth`, so the loss was
  not reported. (The global `ratelimit.*` limits were already checked.)
- The `proxyprotocol` trust gate now canonicalizes the peer address before
  matching it against the trusted-upstream CIDRs, so a trusted IPv4 upstream that
  reaches a dual-stack (`::`) listener as an IPv4-mapped address (`::ffff:a.b.c.d`)
  is recognised instead of being rejected. The raw address was passed to
  `Cidr::contains`, which treats a mapped address as IPv6 and never matches an
  IPv4 CIDR — so enabling `proxyprotocol` with IPv4 trust entries on a dual-stack
  listener dropped every connection from the legitimate upstream. Other rule
  paths already canonicalize; this brings the trust check in line.
- The userlist and config-wizard backups now refuse a symlinked *source* path,
  not just a symlinked `.bak` destination. The file being backed up was opened
  with a plain `File::open`, which follows a symlink, so a symlink planted at the
  userlist/config path could redirect the copy and stream an arbitrary target
  file (e.g. credentials read out of another file) into `.bak` under a privileged
  run. The source is now opened `O_NOFOLLOW` on Unix and must be a regular file;
  the `.bak` destination was already protected by the temp-file + atomic rename.
- A `socks`/`client` rule address selector now rejects stray or misspelled tokens
  instead of silently ignoring them. The parser recognised only an exact `port`
  token and dropped anything else, so a typo like `to: 0.0.0.0/0 ports = 443`
  (note the trailing `s`) parsed as *no port restriction* — i.e. **all ports** —
  silently broadening an allow rule. A token after the address that is not `port`,
  an extra word before `port`, or garbage after the range is now a parse error.
  The documented `ADDR port = RANGE` form still parses (the `=` stays optional,
  e.g. `port 443`, and ranges like `port = 1024 - 2000` are unchanged).
- A present-but-empty `protocol:` or `command:` selector in a `socks`/`client`
  rule is now a parse error instead of silently meaning *any*. An empty selector
  parsed to an empty set, which the matcher treats as a wildcard, so a directive
  left without a value (e.g. `protocol:` with the intended values dropped, or
  `protocol: command: connect` where the next keyword swallows `protocol`'s value)
  broadened the rule rather than restricting it. Each present selector must now
  carry at least one value; omitting the directive entirely still means "any" for
  that axis. (`method:` already required a value; this extends the same rule to
  `protocol:` and `command:`.)
- Tokens after a rule's closing `}` are now a parse error instead of being
  silently discarded. The block reader stopped at the closing brace, so a
  selector typed *outside* the braces was dropped, leaving the rule broader than
  written. For example, `socks pass { to: 0.0.0.0/0 } command: connect` kept any
  command rather than just `connect`, because the trailing selector was ignored.
  A second rule crammed onto the same line is likewise rejected now; comments
  after `}` are still fine.
- The UDP ASSOCIATE idle timeout is no longer refreshed by traffic the relay
  rejects. Activity was marked *before* a datagram was validated, so a spoofed or
  unrelated source datagram, a malformed header, a fragment, or even bytes on the
  TCP control channel could keep an association — and its relay socket and port —
  alive past `udptimeout`. An off-path host that learned the relay port could
  pin associations open and, with a configured `udp.portrange`, exhaust it. The
  idle timer is now refreshed only once a datagram is fully validated and
  authorized (client direction) or matched to a locked client endpoint (remote
  direction); control-channel data never refreshes it (only its close tears the
  association down). A validated, authorized datagram still counts as activity
  even if the token bucket then polices it, since the client is genuinely active.
- UDP ASSOCIATE replies are now accepted only from a remote the client has
  actually sent to. The relay forwarded any datagram arriving on the outbound
  socket once the client endpoint was locked, so an off-path host that learned
  the socket's port could inject unsolicited UDP to the client. Each association
  now records the destination IPs the client sends to (bounded, with the
  least-recently-recorded evicted at the cap) and drops a reply whose source IP
  is not among them. Matching is on the canonical IP (port-agnostic), so a server
  that answers from a different port still works.
- `maxconnections` and `logrotate.keep` no longer truncate a value too large for
  the platform's pointer width. They were cast with `u64 as usize`, which wraps a
  value above `usize::MAX` on a 32-bit target; the value is now rejected at parse
  time instead.
- `maxconnections` and `logrotate.keep` are now also bounded at the top.
  `maxconnections` is passed to `Semaphore::new`, which panics above
  `Semaphore::MAX_PERMITS`, so an absurd value crashed the server at startup;
  `logrotate.keep` drives an O(n) rename loop on each rotation, so an absurd value
  stalled logging. Both are now rejected during configuration validation.
- DNS resolution is now bounded by a deadline (`dns.timeout`, default 5s). The
  CONNECT path awaited resolution with no timeout (only the *connect* had one),
  and the UDP relay resolved domain targets inside its single client→remote loop,
  so a slow or wedged resolver could pin a connection permit or stall UDP
  forwarding. Resolution now fails with a timeout at the deadline (the CONNECT
  path replies host-unreachable; UDP drops the datagram). `dns.timeout: 0` is
  rejected, since it would time out every lookup.
- The config wizard's backup is now written to a fresh `create_new` temp file and
  atomically renamed over `<name>.bak`, instead of `std::fs::copy` after removing
  the old backup. A wizard run in an attacker-writable directory could otherwise
  have the backup write redirected through a symlink raced onto the backup path
  (the same hardening already applied to the userlist backup).
- The background ACME certificate-renewal task is now aborted when the `Server`
  is dropped, instead of being left running detached. This prevents a leaked
  task when a server is bound and dropped without running to process exit.
- The ACME certificate cache directory is now created owner-only (mode `0700` on
  Unix), and a pre-placed symlink (or non-directory) at its path is rejected.
  `ensure_writable_dir` used `create_dir_all`, which silently follows a symlink,
  so on a console/custom deployment without the systemd unit's
  `StateDirectoryMode=0750` an attacker who could write the parent could redirect
  the ACME account key and issued certificates, and the directory could be
  group/other-readable. An existing directory is tightened to `0700` best-effort
  (a cache owned by another user only warns). The write-probe was already
  symlink-safe (`create_new`).
- UDP ASSOCIATE no longer silently drops IPv6 destinations. The single outbound
  socket was bound to `external` (default `0.0.0.0`, IPv4-only), so datagrams to
  an IPv6 target failed to send — and the error was discarded — while the TCP
  path already chose the socket family per target. When `external` is
  unspecified the outbound is now a dual-stack socket that reaches both families
  (IPv4 sent as `::ffff:` mapped); a concrete `external` still pins the source
  family. Outbound `send_to` failures are now counted via a new
  `alighieri_udp_send_failures_total` metric instead of being dropped silently.
- A `dns.cachettl` change now takes effect immediately on hot reload. Cache
  entries previously stored an absolute expiry computed from the TTL in force
  when they were cached, so lowering `dns.cachettl` (e.g. 1h → 60s) left existing
  entries alive for up to the old TTL — even though the resolver/cache is kept
  across reloads. Entries now record their insertion time and liveness is judged
  against the *current* TTL at lookup, so a reduced TTL shortens existing entries
  at once (and a raised one extends them).
- Userlist management (`alighieri user …`) no longer follows a symlink planted
  at a `.lock` or `.bak` sidecar path. Both are created in the userlist's own
  directory; if that directory was attacker-writable, a pre-placed symlink could
  previously be truncated (the lock's `set_len(0)`) or have credentials copied
  through it (the backup) when the command ran with elevated privileges. The
  lock now refuses a symlink and opens with `O_NOFOLLOW` on Unix, and the backup
  is written to a fresh `create_new` temp file and atomically renamed into place
  (rename replaces the link instead of following it). The temporary file was
  already safe (`create_new`/`O_EXCL`).
- UDP ASSOCIATE is now authorised before any resources are allocated: if the
  `socks` rules could not permit UDP for the client (a `command: connect` only
  policy, or a wildcard `block` that matches first), the request is rejected with
  "connection not allowed by ruleset" instead of binding a relay socket and
  replying success only for the per-datagram checks to drop every datagram while
  the association lingers until the idle timeout. The check honours first-match
  ordering and is conservative about wildcard blocks, so destination-restricted
  UDP policies are never falsely rejected; per-datagram destination checks are
  unchanged for clients that pass this gate.
- RFC 1929 authentication now rejects a zero-length username before it reaches
  an auth backend (notably `auth.command`, which would otherwise be handed a
  blank credential). An empty password is still accepted, since the userlist
  plaintext format permits one.
- Duplicate usernames in a userlist now log a warning (with the line number)
  identifying that a later entry overrides an earlier one, instead of silently
  shadowing it. The last entry still wins, so existing userlists keep loading.

### Documentation

- The per-rule hit metrics (`alighieri_rule_hits_total`,
  `alighieri_rule_named_hits_total`) are documented as best-effort: they may
  undercount under heavy load/scrape contention because the hot path never
  blocks on the metrics lock. Aggregate counters remain exact.
- The stop/shutdown docs no longer describe the stop as a "graceful stop", which
  could imply in-flight connections are drained. On stop (or OS `SHUTDOWN`) the
  listener is dropped and the process exits promptly — logs are flushed and the
  Windows service reports a clean `Stopped` status, but connections still in
  flight are cut at exit, not drained. Wording in the README and the Windows
  service guide now says so explicitly.

## [0.2.0] - 2026-06-21

### Changed

- The systemd installer (`scripts/alighieri.sh`) now makes Let's Encrypt work
  under the hardened unit with no manual edits: it provisions a writable
  `StateDirectory=` (`/var/lib/alighieri`) for the ACME certificate cache —
  previously `ProtectSystem=strict` left it read-only — and automatically grants
  `CAP_NET_BIND_SERVICE` when the config enables `tls.acme.*` or binds an
  `internal:` port below 1024, so the non-root service can bind `:443`.
  Otherwise the capability set stays empty. The need is detected by asking the
  binary (`alighieri --check --json`), so it honours case-insensitive keywords,
  `include:` files, and `internal:` last-wins. A new `--purge-state` uninstall
  flag (included in `--purge-all`) removes the cache directory.
- Minimum supported Rust version raised from 1.85 to **1.88**, required by the
  RUSTSEC-2026-0009-patched `time` crate that the ACME (Let's Encrypt) support
  pulls in transitively. Prebuilt binaries and the container image are
  unaffected; only building from source needs the newer toolchain.
- `ratelimit.byterate` is now a per-client **token-bucket bandwidth throttle**
  instead of a hard fixed-window cap. The `BYTES/WINDOW_SECONDS` value is
  reinterpreted as a sustained rate (`BYTES / WINDOW`) with a burst up to
  `BYTES`. TCP relays are *shaped* — slowed via read backpressure rather than
  torn down when the budget is spent — and UDP datagrams over the rate are
  policed (dropped), so a sustained legitimate flow is throttled smoothly
  instead of stalling or being cut. Both directions still share one per-client
  budget.

### Added

- `alighieri --check --json` now also reports the effective `listen` address
  (`internal:` is last-wins) and whether `acme` is enabled, so tooling can read
  the resolved configuration facts without reparsing the file.
- Automatic TLS certificates from Let's Encrypt (ACME) for the TLS listener:
  set `tls.acme.domains` (plus a `tls.acme.cache` directory and optional
  `tls.acme.email`) instead of `tls.certfile`/`tls.keyfile`, and Alighieri
  obtains and renews certificates in the background. Validation uses the
  TLS-ALPN-01 challenge answered on the listener itself, so it needs no port 80
  or DNS API but requires the listener reachable on port 443. A
  `tls.acme.staging` toggle selects the Let's Encrypt staging environment for
  testing.
- Official multi-arch (`linux/amd64`, `linux/arm64`) container image published to
  the GitHub Container Registry (`ghcr.io/wiresock/alighieri`) on each release,
  built on a distroless non-root base (no shell, `--read-only`-friendly). A
  `Dockerfile` builds it from source by cross-compiling per target arch.
- ARM64 release binaries: `aarch64-unknown-linux-gnu` and
  `aarch64-pc-windows-msvc` are now built and attached to releases, validated on
  every change by a CI cross-build job.
- Per-rule `bandwidth: BYTES/WINDOW_SECONDS` selector on `socks` rules: throttles
  each matching CONNECT relay with a per-session token bucket (sustained
  `BYTES / WINDOW`, burst up to `BYTES`), shaped like `ratelimit.byterate`. A
  session is bounded by both its per-client `byterate` and the matched rule's
  limit, whichever is tighter. Valid only in `socks` rules and applied to CONNECT
  (UDP keeps the per-client limit).
- `auth.command` external authentication hook: when set, username/password
  verification runs an external program (the username and password are written
  to its stdin; exit `0` allows) instead of the userlist, so credentials can be
  checked against LDAP / OIDC / PAM / anything via a script. Successful results
  are cached like the userlist path, and the `username` method no longer
  requires a `userlist` when a command is configured.
- `proxyprotocol` config option: accept the PROXY protocol (v1 text and v2
  binary) from trusted upstream load balancers (HAProxy, nginx, AWS/GCP NLBs),
  so `client` rules, abuse limits, metrics, and logs key on the real client
  address rather than the balancer. Only connections from the configured trusted
  CIDRs are honoured — and required to carry a header — while others are
  rejected, which prevents source-address spoofing.
- `socks` rule `to:` selectors now accept hostname patterns: `.example.com`
  matches the domain and all subdomains, and a bare `example.com` matches that
  exact host. They are matched against the requested destination *before* DNS
  resolution, so a rule allowlists the name the client asked for rather than
  whatever it resolves to. `from:` selectors and `client` rule `to:` remain
  IP/CIDR-only.

## [0.1.1] - 2026-06-17

### Added

- `udp.portrange` config option to bind the client-facing UDP relay socket (the
  `BND.PORT` advertised in the UDP ASSOCIATE reply) within a fixed inclusive
  port range instead of an OS-assigned ephemeral port, so the inbound UDP ports
  can be opened predictably on a firewall. Unset keeps the previous ephemeral
  behaviour.

## [0.1.0] - 2026-06-17

Initial public release. Dual-licensed under `AGPL-3.0-or-later`, with a
commercial license available for proprietary use (see
[`LICENSING.md`](LICENSING.md)).

### Added

- SOCKS5 (RFC 1928) TCP `CONNECT` and UDP `ASSOCIATE` — including IPv4-mapped
  clients on dual-stack `[::]` listeners — with username/password authentication
  (RFC 1929) backed by Argon2id userlist hashes and a verified credential cache.
- Dante-inspired configuration with deny-by-default `client` / `socks` ACL
  rules — CIDR, port, command, protocol, and auth-method selectors, across IPv4
  and IPv6 — plus named rules and `include` support.
- DNS resolution policy: address-family preference, all-address TCP fallback,
  post-resolution deny categories, and optional answer caching with request
  coalescing.
- Optional Prometheus-style metrics endpoint; structured text/JSON logging with
  size-based rotation and a non-blocking background writer.
- Per-client rate limits and abuse controls (connection rate, auth-failure
  rate, concurrent connections, and a `ratelimit.byterate` hard cap that logs a
  warning when a client trips it).
- Relay tuning for sustained high-rate UDP: larger kernel socket buffers and
  resilience to transient `recv_from` errors.
- Optional TLS-wrapped listener (rustls 0.23, `ring` provider).
- Hot reload of policy, DNS, auth, userlist, and timeout settings on `SIGHUP`
  (Unix) and via the Service Control Manager (Windows).
- Windows Service integration with Windows Event Log reporting.
- Linux systemd lifecycle manager (`scripts/alighieri.sh`): install, upgrade,
  uninstall, and status, with a self-bootstrapping standalone mode and an
  `install-linux.sh` compatibility shim.
- A short-lived, loopback-only configuration wizard that can generate a new
  config or import and edit an existing one; it logs to stdout by default, with
  file logging opt-in.
- Userlist management commands: `user add`, `user delete`, `user list`, and
  `user verify`.
- Configuration validation (`--check`, `--check --json`), machine-readable
  reload metadata (`config metadata --json`), and a `--version` / `-V` flag.

[Unreleased]: https://github.com/wiresock/alighieri/compare/v0.9.1...HEAD
[0.9.1]: https://github.com/wiresock/alighieri/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/wiresock/alighieri/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/wiresock/alighieri/compare/v0.7.3...v0.8.0
[0.7.3]: https://github.com/wiresock/alighieri/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/wiresock/alighieri/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/wiresock/alighieri/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/wiresock/alighieri/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/wiresock/alighieri/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/wiresock/alighieri/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/wiresock/alighieri/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/wiresock/alighieri/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/wiresock/alighieri/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/wiresock/alighieri/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/wiresock/alighieri/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/wiresock/alighieri/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/wiresock/alighieri/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/wiresock/alighieri/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/wiresock/alighieri/releases/tag/v0.1.0
