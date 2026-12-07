//! The `/healthz` verdict for a box that fronts several boxes.
//!
//! An external prober calls `/healthz` on every box and takes a box out of DNS
//! when it fails. This module decides that answer, from facts gathered by the
//! caller: whether the box is draining, whether the local runtime is ready,
//! how old the fleet view is, and what the last canary round trip through the
//! private network saw. It returns a plain `Verdict`; building the response is
//! the request path's job.
//!
//! The canary exists because a box whose private network is down still runs,
//! still answers on its public address, and cannot forward a single request. A
//! ready runtime and a fresh view therefore say nothing on their own: only a
//! round trip to a peer does.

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
    /// Age of the fleet view the edge routes by, `None` when there is none.
    pub view_age_ms: Option<u64>,
    /// What the canary last saw.
    pub canary: CanaryResult,
}

/// The answer for `/healthz`: status, headers and a short text body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: &'static str,
}

/// Decides the `/healthz` answer, first match wins.
///
/// Draining comes first so the prober delists a box the moment it stops taking
/// new work; every other failure means the box cannot serve right now.
pub fn verdict(i: &Inputs, max_view_age_ms: u64) -> Verdict {
    let mut headers = vec![("cache-control", "no-store"), ("connection", "close")];
    let (status, body) = if i.draining {
        headers.push(("sb-draining", "1"));
        (503, "draining")
    } else if !i.local_ready {
        headers.push(("sb-health", "not-ready"));
        (503, "not ready")
    } else if i.view_age_ms.is_none_or(|age_ms| age_ms > max_view_age_ms) {
        headers.push(("sb-health", "stale-view"));
        (503, "stale view")
    } else if matches!(
        i.canary,
        CanaryResult::Failed { .. } | CanaryResult::TimedOut
    ) {
        headers.push(("sb-health", "canary"));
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
/// finishes.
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
/// different route.
pub fn is_probe_request(host: &str, path: &str, probe_host: &str) -> bool {
    without_port(host).eq_ignore_ascii_case(without_port(probe_host))
        && path.split('?').next().unwrap_or(path) == "/healthz"
}

/// `host` without a trailing `:port`; a bracketed IPv6 literal keeps its brackets.
fn without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return match rest.find(']') {
            Some(end) => &host[..end + 2],
            None => host,
        };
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
            view_age_ms: Some(100),
            canary: CanaryResult::NotConfigured,
        }
    }

    fn header(v: &Verdict, name: &str) -> Option<&'static str> {
        v.headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| *value)
    }

    fn store_headers(v: &Verdict) -> (Option<&'static str>, Option<&'static str>) {
        (header(v, "cache-control"), header(v, "connection"))
    }

    #[test]
    fn a_ready_box_with_a_fresh_view_answers_ok() {
        let v = verdict(&healthy(), 10_000);
        assert_eq!(v.status, 200);
        assert_eq!(v.body, "ok");
        assert_eq!(store_headers(&v), (Some("no-store"), Some("close")));
        assert_eq!(header(&v, "sb-health"), None);
        assert_eq!(header(&v, "sb-draining"), None);
    }

    #[test]
    fn draining_answers_503_at_once_and_wins_over_everything() {
        let inputs = Inputs {
            draining: true,
            local_ready: false,
            view_age_ms: None,
            canary: CanaryResult::TimedOut,
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "draining");
        assert_eq!(header(&v, "sb-draining"), Some("1"));
        assert_eq!(header(&v, "sb-health"), None);
        assert_eq!(store_headers(&v), (Some("no-store"), Some("close")));
    }

    #[test]
    fn a_not_ready_runtime_answers_503() {
        let inputs = Inputs {
            local_ready: false,
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "not ready");
        assert_eq!(header(&v, "sb-health"), Some("not-ready"));
        assert_eq!(header(&v, "sb-draining"), None);
        assert_eq!(store_headers(&v), (Some("no-store"), Some("close")));
    }

    #[test]
    fn a_missing_view_is_stale() {
        let inputs = Inputs {
            view_age_ms: None,
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "stale view");
        assert_eq!(header(&v, "sb-health"), Some("stale-view"));
        assert_eq!(store_headers(&v), (Some("no-store"), Some("close")));
    }

    #[test]
    fn an_old_view_is_stale_and_one_at_the_limit_is_not() {
        let old = Inputs {
            view_age_ms: Some(10_001),
            ..healthy()
        };
        assert_eq!(verdict(&old, 10_000).status, 503);
        assert_eq!(
            header(&verdict(&old, 10_000), "sb-health"),
            Some("stale-view")
        );

        let at_limit = Inputs {
            view_age_ms: Some(10_000),
            ..healthy()
        };
        assert_eq!(verdict(&at_limit, 10_000).status, 200);
    }

    #[test]
    fn a_failed_canary_answers_503() {
        let inputs = Inputs {
            canary: CanaryResult::Failed {
                reason: "connect refused".to_string(),
            },
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(v.body, "canary failed");
        assert_eq!(header(&v, "sb-health"), Some("canary"));
        assert_eq!(store_headers(&v), (Some("no-store"), Some("close")));
    }

    #[test]
    fn a_timed_out_canary_answers_503() {
        let inputs = Inputs {
            canary: CanaryResult::TimedOut,
            ..healthy()
        };
        let v = verdict(&inputs, 10_000);
        assert_eq!(v.status, 503);
        assert_eq!(header(&v, "sb-health"), Some("canary"));
    }

    #[test]
    fn an_answering_canary_and_an_absent_one_both_count_as_ok() {
        let answering = Inputs {
            canary: CanaryResult::Ok { ms: 3 },
            ..healthy()
        };
        assert_eq!(verdict(&answering, 10_000).status, 200);
        assert_eq!(verdict(&healthy(), 10_000).status, 200);
    }

    #[test]
    fn the_order_is_draining_then_ready_then_view_then_canary() {
        // A stale view hides a broken canary: the view is reported first.
        let stale_and_broken = Inputs {
            view_age_ms: Some(60_000),
            canary: CanaryResult::TimedOut,
            ..healthy()
        };
        let v = verdict(&stale_and_broken, 10_000);
        assert_eq!(header(&v, "sb-health"), Some("stale-view"));

        // A runtime that is not ready hides the stale view and the canary too.
        let not_ready = Inputs {
            local_ready: false,
            view_age_ms: None,
            canary: CanaryResult::TimedOut,
            ..healthy()
        };
        let v = verdict(&not_ready, 10_000);
        assert_eq!(header(&v, "sb-health"), Some("not-ready"));

        // Draining hides all of them.
        let draining = Inputs {
            draining: true,
            local_ready: false,
            view_age_ms: None,
            canary: CanaryResult::TimedOut,
        };
        let v = verdict(&draining, 10_000);
        assert_eq!(header(&v, "sb-draining"), Some("1"));
        assert_eq!(header(&v, "sb-health"), None);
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
