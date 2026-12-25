//! Small shared helpers.

use std::time::Duration;

/// Capped exponential backoff for a run of `attempt` consecutive failures:
/// `base * 2^(attempt - 1)`, clamped to `max`. Callers pass the 1-based streak
/// length; `0` and `1` both yield `base`. The exponent is bounded only to keep
/// the `1u32 << shift` multiply in range (`base * 2^31` exceeds any practical
/// `max`), so `max` is the effective ceiling for any realistic `base`/`max`.
/// Used to keep a retry loop (accept, UDP recv) from spinning hot when an error
/// persists, while recovering quickly from a single transient failure.
pub fn capped_exponential_backoff(attempt: u32, base: Duration, max: Duration) -> Duration {
    let shift = attempt.saturating_sub(1).min(31);
    base.saturating_mul(1u32 << shift).min(max)
}

/// Compares two byte slices in constant time relative to their contents.
///
/// Returns `false` immediately if the lengths differ (length is not itself a
/// secret here), otherwise XOR-accumulates every byte so the running time does
/// not depend on the position of the first mismatch. Used wherever a secret is
/// compared — credential verification and the config-wizard token.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Idle time before the kernel starts probing a silent TCP connection, and the
/// gap between probes.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(120);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Turns on TCP keepalive for a proxied connection.
///
/// A relay with no idle timeout (`iotimeout: 0`, the default) waits on both
/// peers indefinitely. A peer that vanishes without closing — a host that
/// loses power, a NAT that drops the mapping — sends nothing more, so without
/// keepalive its connection would hold a slot and two sockets until restart.
/// With it the kernel probes the silent peer and fails the socket after a few
/// unanswered probes. Idle-but-live connections are unaffected.
pub(crate) fn enable_tcp_keepalive(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
}

/// Displays untrusted text (a client-supplied username, say) safely in a log
/// line.
///
/// An ordinary value is written as-is, so log output for well-formed input is
/// unchanged. A value that could be mistaken for log structure — one holding a
/// control character (a newline forges a second line, an escape sequence
/// recolours the terminal), whitespace or `=` (which forge an extra `key=value`
/// field), a quote, a backslash or any other non-printable character — is
/// written in its quoted, escaped `Debug` form instead.
pub struct LogSafe<'a>(pub &'a str);

impl std::fmt::Display for LogSafe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `escape_debug` yields the character itself only when it is printable
        // and needs no escaping; anything else expands to several characters.
        let plain = !self.0.is_empty()
            && self
                .0
                .chars()
                .all(|c| !c.is_whitespace() && c != '=' && c.escape_debug().len() == 1);
        if plain {
            f.write_str(self.0)
        } else {
            write!(f, "{:?}", self.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keepalive_is_enabled_on_a_connected_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(!socket2::SockRef::from(&stream).keepalive().unwrap());
        enable_tcp_keepalive(&stream).unwrap();
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    }

    #[test]
    fn log_safe_leaves_ordinary_values_untouched() {
        for value in [
            "alice",
            "bob.smith@example.com",
            "user-01_x+y",
            "Zoë",
            "用户",
        ] {
            assert_eq!(LogSafe(value).to_string(), value);
        }
    }

    #[test]
    fn log_safe_quotes_anything_that_could_forge_log_structure() {
        // A newline would start a forged log line; ESC would inject terminal
        // control sequences; a space or `=` would forge another field.
        assert_eq!(
            LogSafe("x\n2026-01-01 WARN forged").to_string(),
            r#""x\n2026-01-01 WARN forged""#
        );
        assert_eq!(LogSafe("a\u{1b}[31mb").to_string(), r#""a\u{1b}[31mb""#);
        assert_eq!(
            LogSafe("bob peer=1.2.3.4").to_string(),
            r#""bob peer=1.2.3.4""#
        );
        assert_eq!(LogSafe("a=b").to_string(), r#""a=b""#);
        assert_eq!(LogSafe("say\"hi\"").to_string(), r#""say\"hi\"""#);
        assert_eq!(LogSafe("back\\slash").to_string(), r#""back\\slash""#);
        // A bidirectional override reorders what a reader sees.
        assert_eq!(LogSafe("a\u{202e}b").to_string(), r#""a\u{202e}b""#);
        assert_eq!(LogSafe("").to_string(), r#""""#);
    }

    #[test]
    fn constant_time_eq_basic() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn capped_exponential_backoff_grows_then_caps() {
        let base = Duration::from_millis(5);
        let max = Duration::from_secs(1);
        // 0 and 1 both yield the base; then it doubles; then it clamps at max.
        assert_eq!(capped_exponential_backoff(0, base, max), base);
        assert_eq!(capped_exponential_backoff(1, base, max), base);
        assert_eq!(capped_exponential_backoff(2, base, max), base * 2);
        assert_eq!(capped_exponential_backoff(3, base, max), base * 4);
        assert_eq!(capped_exponential_backoff(u32::MAX, base, max), max);
        // A pair where max > base * 2^16 must still reach max — the exponent cap
        // must not become a second, lower ceiling.
        assert_eq!(
            capped_exponential_backoff(u32::MAX, Duration::from_nanos(1), Duration::from_secs(1)),
            Duration::from_secs(1)
        );
        // Monotonic non-decreasing and always within [base, max].
        let mut prev = Duration::ZERO;
        for attempt in 0..40 {
            let d = capped_exponential_backoff(attempt, base, max);
            assert!(d >= prev && d >= base && d <= max);
            prev = d;
        }
    }
}
