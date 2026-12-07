//! The `/healthz` verdict for a box that fronts several boxes.
//!
//! An external prober calls `/healthz` on every box and takes a box out of DNS
//! when it fails. This module decides that answer, from facts gathered by the
//! caller: whether the box is draining, whether its local runtime can be used
//! (directly or by forwarding), and what the last canary round trip through the
//! private network saw. It returns a plain `Verdict`; building the response is
//! the request path's job.
//!
//! The canary exists because a box whose private network is down still runs,
//! still answers on its public address, and cannot forward a single request. A
//! ready runtime on its own therefore says nothing: only a recent round trip to
//! a peer does. A canary result with no age, or one older than the caller's
//! limit, is not evidence of anything either, so it fails like a timeout.
//!
//! The view age is carried for the caller but is not part of this answer. An old
//! view means the edge parks instead of routing (leaders unknown), which is not
//! by itself a reason to delist the box.

#![allow(dead_code)] // the request path wires these in; until then nothing calls them.

use std::future::Future;
use std::time::Duration;

/// What the last canary round trip saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryResult {
    /// No canary is configured for this box, which is not a failure.
    NotConfigured,
    /// A peer answered the canary round trip in `ms` milliseconds.
    Ok { ms: u64 },
    /// The round trip reached something that could not answer, or errored.
    Failed { reason: String },
    /// The round trip did not finish before its timeout.
    TimedOut,
}

/// Everything the verdict depends on, gathered by the caller.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// `/run/sproutboat/drain` exists: the box is on its way out.
    pub draining: bool,
    /// The local runtime accepts work.
    pub local_ready: bool,
    /// Some work can be forwarded to a peer that leads, so a box whose own
    /// runtime is restarting can still serve by forwarding.
    pub forwardable_leader: bool,
    /// Age of the fleet view, `None` when there is none. Not part of this
    /// answer; the caller uses it to decide how it routes.
    pub view_age_ms: Option<u64>,
    /// What the canary last saw.
    pub canary: CanaryResult,
    /// Milliseconds since that result was recorded, `None` when it never was.
    pub canary_age_ms: Option<u64>,
}

/// The answer for `/healthz`: status, headers and a short text body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: &'static str,
}

/// Age of a wall-clock timestamp in milliseconds; a timestamp in the future
/// reads as age 0 rather than wrapping around.
pub fn age_ms(now_ms: u64, written_ms: u64) -> u64 {
    now_ms.saturating_sub(written_ms)
}

/// Decides the `/healthz` answer, first match wins.
///
/// Draining comes first so the prober delists a box the moment it stops taking
/// new work. A runtime that is not ready fails only when there is nowhere to
/// forward: a restart on one box should not delist it while its peers lead.
pub fn verdict(i: &Inputs, max_canary_age_ms: u64) -> Verdict {
    let mut headers = vec![("cache-control", "no-store"), ("connection", "close")];
    let canary_failed = match i.canary {
        CanaryResult::NotConfigured => false,
        CanaryResult::Failed { .. } | CanaryResult::TimedOut => true,
        CanaryResult::Ok { .. } => i.canary_age_ms.is_none_or(|age| age > max_canary_age_ms),
    };
    let (status, body) = if i.draining {
        headers.push(("sb-draining", "1"));
        (503, "draining")
    } else if !i.local_ready && !i.forwardable_leader {
        (503, "not ready")
    } else if canary_failed {
        (503, "canary failed")
    } else {
        (200, "ok")
    };
    Verdict {
        status,
        headers,
        body,
    }
}

/// Times one injected canary round trip.
///
/// `f` performs the round trip and returns `Err(reason)` when it reached
/// something that could not answer; the elapsed time becomes `Ok { ms }`. A
/// round trip slower than `timeout` is `TimedOut` whether or not it eventually
/// finishes. The timeout starts when the future is first polled, so blocking
/// work done synchronously inside `f` is not covered.
pub async fn run_canary<F, Fut>(f: F, timeout: Duration) -> CanaryResult
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let start = tokio::time::Instant::now();
    match tokio::time::timeout(timeout, f()).await {
        Ok(Ok(())) => CanaryResult::Ok {
            ms: start.elapsed().as_millis() as u64,
        },
        Ok(Err(reason)) => CanaryResult::Failed { reason },
        Err(_) => CanaryResult::TimedOut,
    }
}

/// Whether a request is this box's health probe.
///
/// The host must be the probe host exactly (any case, any port), and the path
/// must be `/healthz`: the query is not compared, and `/healthz/` is a
/// different route. With no probe host configured, no request is the probe,
/// not even one with an empty or port-only Host.
pub fn is_probe_request(host: &str, path: &str, probe_host: &str) -> bool {
    let probe = without_port(probe_host);
    if probe.is_empty() {
        return false;
    }
    without_port(host).eq_ignore_ascii_case(probe)
        && path.split('?').next().unwrap_or(path) == "/healthz"
}

/// `host` without a trailing `:port`. A bracketed IPv6 literal keeps its
/// brackets, and a value with more than one colon and no brackets is an
/// unbracketed IPv6 literal, which has no port to strip.
fn without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.find(']') {
            Some(end) => &host[..end + 2],
            None => host,
        };
    }
    if host.bytes().filter(|b| *b == b':').count() > 1 {
        return host;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> Inputs {
        Inputs {
            draining: false,
            local_ready: true,
            forwardable_leader: true,
            view_age_ms: Some(100),
            canary: CanaryResult::NotConfigured,
            canary_age_ms: None,
        }
    }

    fn header(v: &Verdict, name: &str) -> Option<&'static str> {
        v.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| *value)
    }

    #[test]
    fn a_ready_box_answers_ok_with_only_the_store_headers() {
        let v = verdict(&healthy(), 10_000);
        assert_eq!(v.status, 200);
        assert_eq!(v.body, "ok");
        assert_eq!(
            v.headers,
            vec![("cache-control", "no-store"), ("connection", "close")]
        );
    }

    #[test]
    fn draining_answers_503_at_once_and_wins_over_everything() {
        let inputs = Inputs {
            draining: true,
            local_ready: false,
            forwardable_leader: false,
            view_age_ms: None,
            canary: CanaryResult::TimedOut,
            canary_age_ms: Some(0),
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "draining");
        assert_eq!(
            v.headers,
            vec![
                ("cache-control", "no-store"),
                ("connection", "close"),
                ("sb-draining", "1"),
            ]
        );
    }

    #[test]
    fn not_ready_with_a_place_to_forward_answers_ok() {
        let inputs = Inputs {
            local_ready: false,
            forwardable_leader: true,
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 200);
        assert_eq!(v.body, "ok");
    }

    #[test]
    fn not_ready_with_nowhere_to_forward_answers_503() {
        let inputs = Inputs {
            local_ready: false,
            forwardable_leader: false,
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "not ready");
        assert_eq!(header(&v, "sb-draining"), None);
    }

    #[test]
    fn a_failed_canary_answers_503() {
        let inputs = Inputs {
            canary: CanaryResult::Failed {
                reason: "connect refused".to_string(),
            },
            canary_age_ms: Some(1),
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "canary failed");
    }

    #[test]
    fn a_timed_out_canary_answers_503() {
        let inputs = Inputs {
            canary: CanaryResult::TimedOut,
            canary_age_ms: Some(1),
            ..healthy()
        };
        assert_eq!(verdict(&inputs, 10_000).status, 503);
    }

    #[test]
    fn a_recent_canary_ok_answers_ok() {
        let inputs = Inputs {
            canary: CanaryResult::Ok { ms: 3 },
            canary_age_ms: Some(10_000),
            ..healthy()
        };
        assert_eq!(verdict(&inputs, 10_000).status, 200);
    }

    #[test]
    fn an_old_canary_ok_counts_as_failed() {
        let old = Inputs {
            canary: CanaryResult::Ok { ms: 3 },
            canary_age_ms: Some(10_001),
            ..healthy()
        };
        let v = verdict(&old, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "canary failed");

        // At the limit it is still recent; above it, it is not.
        let at_limit = Inputs {
            canary: CanaryResult::Ok { ms: 3 },
            canary_age_ms: Some(10_000),
            ..healthy()
        };
        assert_eq!(verdict(&at_limit, 10_000).status, 200);
    }

    #[test]
    fn a_canary_result_with_no_age_counts_as_failed() {
        let inputs = Inputs {
            canary: CanaryResult::Ok { ms: 3 },
            canary_age_ms: None,
            ..healthy()
        };
        assert_eq!(verdict(&inputs, 10_000).status, 503);
    }

    #[test]
    fn an_absent_canary_counts_as_ok() {
        let v = verdict(&healthy(), 10_000);
        assert_eq!(v.status, 200);
        assert_eq!(header(&v, "sb-draining"), None);
    }

    #[test]
    fn the_view_age_is_not_part_of_the_answer() {
        let missing = Inputs {
            view_age_ms: None,
            ..healthy()
        };
        assert_eq!(verdict(&missing, 10_000).status, 200);

        let old = Inputs {
            view_age_ms: Some(600_000),
            ..healthy()
        };
        assert_eq!(verdict(&old, 10_000).status, 200);
    }

    #[test]
    fn not_ready_hides_the_canary_and_draining_hides_both() {
        let not_ready_and_no_canary = Inputs {
            local_ready: false,
            forwardable_leader: false,
            canary: CanaryResult::TimedOut,
            canary_age_ms: Some(0),
            ..healthy()
        };
        let v = verdict(&not_ready_and_no_canary, 10_000);
        assert_eq!(v.body, "not ready");

        let draining = Inputs {
            draining: true,
            local_ready: false,
            forwardable_leader: false,
            canary: CanaryResult::TimedOut,
            canary_age_ms: Some(0),
            ..healthy()
        };
        let v = verdict(&draining, 10_000);
        assert_eq!(v.body, "draining");
    }

    #[test]
    fn every_answer_closes_the_connection_and_is_never_stored() {
        let cases = [
            healthy(),
            Inputs {
                draining: true,
                ..healthy()
            },
            Inputs {
                local_ready: false,
                forwardable_leader: false,
                ..healthy()
            },
            Inputs {
                canary: CanaryResult::TimedOut,
                canary_age_ms: Some(0),
                ..healthy()
            },
        ];
        for inputs in cases {
            let v = verdict(&inputs, 10_000);
            assert_eq!(header(&v, "cache-control"), Some("no-store"));
            assert_eq!(header(&v, "connection"), Some("close"));
            // `sb-health` is not part of the contract.
            assert_eq!(header(&v, "sb-health"), None);
        }
    }

    #[test]
    fn an_age_never_wraps_when_the_timestamp_is_in_the_future() {
        assert_eq!(age_ms(1_000_000, 2_000_000), 0);
        assert_eq!(age_ms(2_000_000, 1_000_000), 1_000_000);
        assert_eq!(age_ms(1_500, 1_500), 0);
    }

    #[tokio::test]
    async fn a_canary_that_sleeps_past_the_timeout_times_out() {
        let result = run_canary(
            || async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(())
            },
            Duration::from_millis(5),
        )
        .await;
        assert_eq!(result, CanaryResult::TimedOut);
    }

    #[tokio::test]
    async fn a_canary_that_answers_is_ok_with_its_elapsed_ms() {
        let result = run_canary(|| async { Ok(()) }, Duration::from_secs(1)).await;
        assert!(matches!(result, CanaryResult::Ok { .. }), "{result:?}");
    }

    #[tokio::test]
    async fn a_canary_that_fails_keeps_the_reason() {
        let result = run_canary(
            || async { Err("peer refused the round trip".to_string()) },
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            result,
            CanaryResult::Failed {
                reason: "peer refused the round trip".to_string()
            }
        );
    }

    #[test]
    fn the_probe_host_match_ignores_case_and_ports() {
        assert!(is_probe_request(
            "box.probe.test",
            "/healthz",
            "box.probe.test"
        ));
        assert!(is_probe_request(
            "BOX.Probe.Test",
            "/healthz",
            "box.probe.test"
        ));
        assert!(is_probe_request(
            "box.probe.test:8080",
            "/healthz",
            "box.probe.test"
        ));
        assert!(is_probe_request(
            "box.probe.test",
            "/healthz",
            "box.probe.test:443"
        ));
        assert!(is_probe_request("[::1]:8080", "/healthz", "[::1]"));
    }

    #[test]
    fn an_unbracketed_ipv6_host_keeps_its_last_group() {
        // More than one colon and no brackets: an IPv6 literal, not host:port.
        assert!(is_probe_request("2001:db8::2", "/healthz", "2001:db8::2"));
        assert!(!is_probe_request("2001:db8::2", "/healthz", "2001:db8::1"));
    }

    #[test]
    fn no_probe_host_means_no_probe() {
        assert!(!is_probe_request("", "/healthz", ""));
        assert!(!is_probe_request(":8080", "/healthz", ""));
        assert!(!is_probe_request("box.probe.test", "/healthz", ""));
        assert!(!is_probe_request("", "/healthz", "box.probe.test"));
    }

    #[test]
    fn the_probe_path_is_exactly_healthz() {
        assert!(is_probe_request(
            "box.probe.test",
            "/healthz",
            "box.probe.test"
        ));
        // The query is not part of the path.
        assert!(is_probe_request(
            "box.probe.test",
            "/healthz?x=1",
            "box.probe.test"
        ));
        assert!(!is_probe_request(
            "box.probe.test",
            "/healthz/",
            "box.probe.test"
        ));
        assert!(!is_probe_request(
            "box.probe.test",
            "/healthz/extra",
            "box.probe.test"
        ));
        assert!(!is_probe_request("box.probe.test", "/", "box.probe.test"));
    }

    #[test]
    fn another_host_is_not_the_probe() {
        assert!(!is_probe_request(
            "app.example.test",
            "/healthz",
            "box.probe.test"
        ));
        // A suffix match is not an exact match.
        assert!(!is_probe_request(
            "other.box.probe.test",
            "/healthz",
            "box.probe.test"
        ));
    }
}
