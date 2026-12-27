use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
struct WindowState {
    requests: VecDeque<Instant>,
    tokens: VecDeque<(Instant, u64)>,
}

/// In-memory 60-second sliding window RPM & TPM limiter keyed by virtual key hash.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, WindowState>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    RpmExceeded { limit: u32 },
    TpmExceeded { limit: u64 },
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record_request(
        &self,
        key_hash: &str,
        rpm_limit: Option<i64>,
        tpm_limit: Option<i64>,
    ) -> RateLimitDecision {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let mut guard = self.buckets.lock().expect("rate limiter mutex poisoned");
        let state = guard.entry(key_hash.to_string()).or_default();

        while let Some(&front) = state.requests.front() {
            if front < cutoff {
                state.requests.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(front, _)) = state.tokens.front() {
            if front < cutoff {
                state.tokens.pop_front();
            } else {
                break;
            }
        }

        if let Some(limit) = rpm_limit.filter(|&v| v > 0)
            && (state.requests.len() as i64) >= limit {
                return RateLimitDecision::RpmExceeded {
                    limit: limit as u32,
                };
            }

        if let Some(limit) = tpm_limit.filter(|&v| v > 0) {
            let used: u64 = state.tokens.iter().map(|(_, t)| *t).sum();
            if used >= (limit as u64) {
                return RateLimitDecision::TpmExceeded {
                    limit: limit as u64,
                };
            }
        }

        state.requests.push_back(now);
        RateLimitDecision::Allowed
    }

    pub fn record_tokens(&self, key_hash: &str, tokens: u64) {
        if tokens == 0 {
            return;
        }
        let now = Instant::now();
        let mut guard = self.buckets.lock().expect("rate limiter mutex poisoned");
        let state = guard.entry(key_hash.to_string()).or_default();
        state.tokens.push_back((now, tokens));
    }
}
