//! Per-session connection state machine and reconnect backoff (requirements §8).

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::ReconnectSettings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    Authenticating,
    Connecting,
    ConfiguringNetwork,
    Connected,
    Reconnecting,
    Disconnecting,
    Failed,
}

impl ConnectionState {
    /// Whether the transition is legal. Self-transitions are not.
    pub fn can_go_to(self, next: ConnectionState) -> bool {
        use ConnectionState::*;
        matches!(
            (self, next),
            (Disconnected, Authenticating)
                | (Authenticating, Connecting | Failed | Disconnecting)
                | (Connecting, ConfiguringNetwork | Reconnecting | Failed | Disconnecting)
                | (ConfiguringNetwork, Connected | Failed | Disconnecting)
                | (Connected, Reconnecting | Disconnecting | Failed)
                | (Reconnecting, Authenticating | Connecting | Failed | Disconnecting)
                | (Disconnecting, Disconnected)
                | (Failed, Disconnected | Authenticating | Reconnecting)
        )
    }

    /// States in which the profile's protected traffic must be blocked when
    /// the fallback policy is `Block` (no usable tunnel right now).
    pub fn tunnel_usable(self) -> bool {
        self == ConnectionState::Connected
    }

    pub fn is_active(self) -> bool {
        !matches!(self, ConnectionState::Disconnected | ConnectionState::Failed)
    }
}

/// Facts the service must observe before a session may be called Connected.
/// A running process alone proves nothing (requirements §8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectedEvidence {
    /// OpenConnect reported the CSTP/DTLS tunnel as established.
    pub tunnel_established: bool,
    /// The tunnel adapter exists (by GUID) and has the assigned address.
    pub address_assigned: bool,
    /// Every planned route was installed and read back from the route table.
    pub routes_verified: bool,
    /// DNS policy (NRPT) for the profile's namespaces was applied, if any.
    pub dns_applied: bool,
}

impl ConnectedEvidence {
    pub fn missing(&self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if !self.tunnel_established {
            m.push("tunnel not established");
        }
        if !self.address_assigned {
            m.push("tunnel address not assigned");
        }
        if !self.routes_verified {
            m.push("routes not verified");
        }
        if !self.dns_applied {
            m.push("DNS policy not applied");
        }
        m
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    #[error("cannot go from {from:?} to {to:?}")]
    Illegal { from: ConnectionState, to: ConnectionState },
    #[error("cannot report Connected: {}", .0.join(", "))]
    MissingEvidence(Vec<&'static str>),
}

#[derive(Debug, Clone)]
pub struct SessionState {
    state: ConnectionState,
    /// Reconnect attempts since the last successful connection.
    attempts: u32,
    last_error: Option<String>,
}

impl Default for SessionState {
    fn default() -> Self {
        Self { state: ConnectionState::Disconnected, attempts: 0, last_error: None }
    }
}

impl SessionState {
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn go(&mut self, to: ConnectionState) -> Result<(), StateError> {
        if to == ConnectionState::Connected {
            return Err(StateError::MissingEvidence(vec!["use mark_connected() with evidence"]));
        }
        self.transition(to)
    }

    pub fn mark_connected(&mut self, ev: ConnectedEvidence) -> Result<(), StateError> {
        let missing = ev.missing();
        if !missing.is_empty() {
            return Err(StateError::MissingEvidence(missing));
        }
        self.transition(ConnectionState::Connected)?;
        self.attempts = 0;
        self.last_error = None;
        Ok(())
    }

    pub fn fail(&mut self, error: impl Into<String>) -> Result<(), StateError> {
        self.transition(ConnectionState::Failed)?;
        self.last_error = Some(error.into());
        Ok(())
    }

    /// Enter Reconnecting and return how long to wait, or `None` if the
    /// policy says to give up (the session then moves to Failed).
    pub fn begin_reconnect(&mut self, policy: &ReconnectSettings, jitter: f64) -> Result<Option<Duration>, StateError> {
        if !policy.enabled || (policy.max_attempts != 0 && self.attempts >= policy.max_attempts) {
            if self.state != ConnectionState::Failed {
                self.fail("reconnect limit reached")?;
            }
            return Ok(None);
        }
        self.transition(ConnectionState::Reconnecting)?;
        let d = backoff(policy, self.attempts, jitter);
        self.attempts += 1;
        Ok(Some(d))
    }

    fn transition(&mut self, to: ConnectionState) -> Result<(), StateError> {
        if !self.state.can_go_to(to) {
            return Err(StateError::Illegal { from: self.state, to });
        }
        self.state = to;
        Ok(())
    }
}

/// Exponential backoff: initial * 2^attempt, capped at max, then scaled by
/// `jitter` in [0.5, 1.0] (caller supplies randomness so this stays testable).
pub fn backoff(policy: &ReconnectSettings, attempt: u32, jitter: f64) -> Duration {
    let base = u64::from(policy.initial_delay_secs.max(1));
    let raw = base.saturating_mul(1u64 << attempt.min(20));
    let capped = raw.min(u64::from(policy.max_delay_secs.max(1)));
    let j = jitter.clamp(0.5, 1.0);
    Duration::from_millis(((capped * 1000) as f64 * j) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConnectionState::*;

    fn all() -> [ConnectionState; 8] {
        [Disconnected, Authenticating, Connecting, ConfiguringNetwork, Connected, Reconnecting, Disconnecting, Failed]
    }

    fn full_evidence() -> ConnectedEvidence {
        ConnectedEvidence { tunnel_established: true, address_assigned: true, routes_verified: true, dns_applied: true }
    }

    #[test]
    fn happy_path() {
        let mut s = SessionState::default();
        s.go(Authenticating).unwrap();
        s.go(Connecting).unwrap();
        s.go(ConfiguringNetwork).unwrap();
        s.mark_connected(full_evidence()).unwrap();
        assert_eq!(s.state(), Connected);
        s.go(Disconnecting).unwrap();
        s.go(Disconnected).unwrap();
    }

    #[test]
    fn no_self_transitions_and_disconnecting_only_ends_disconnected() {
        for st in all() {
            assert!(!st.can_go_to(st), "{st:?}");
        }
        for st in all() {
            assert_eq!(Disconnecting.can_go_to(st), st == Disconnected, "{st:?}");
        }
    }

    #[test]
    fn cannot_skip_to_connected() {
        let mut s = SessionState::default();
        assert!(matches!(s.go(Connected), Err(StateError::MissingEvidence(_))));
        s.go(Authenticating).unwrap();
        s.go(Connecting).unwrap();
        // Process up but network not configured yet.
        assert!(matches!(s.mark_connected(full_evidence()), Err(StateError::Illegal { .. })));
    }

    #[test]
    fn connected_requires_every_piece_of_evidence() {
        let mut s = SessionState::default();
        for st in [Authenticating, Connecting, ConfiguringNetwork] {
            s.go(st).unwrap();
        }
        let ev = ConnectedEvidence { tunnel_established: true, ..Default::default() };
        let err = s.mark_connected(ev).unwrap_err();
        assert_eq!(err, StateError::MissingEvidence(vec!["tunnel address not assigned", "routes not verified", "DNS policy not applied"]));
        assert_eq!(s.state(), ConfiguringNetwork);
    }

    #[test]
    fn only_connected_is_usable() {
        for st in all() {
            assert_eq!(st.tunnel_usable(), st == Connected);
        }
        assert!(!Failed.is_active() && !Disconnected.is_active() && Reconnecting.is_active());
    }

    #[test]
    fn backoff_grows_and_caps() {
        let p = ReconnectSettings { enabled: true, initial_delay_secs: 2, max_delay_secs: 60, max_attempts: 0 };
        let secs: Vec<u64> = (0..7).map(|a| backoff(&p, a, 1.0).as_secs()).collect();
        assert_eq!(secs, [2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(backoff(&p, 0, 0.5), Duration::from_secs(1));
        assert_eq!(backoff(&p, 0, 0.0), Duration::from_secs(1), "jitter is clamped");
        assert_eq!(backoff(&p, 1000, 1.0), Duration::from_secs(60), "no overflow");
    }

    #[test]
    fn reconnect_cycle_resets_after_success_and_respects_limit() {
        let p = ReconnectSettings { enabled: true, initial_delay_secs: 1, max_delay_secs: 10, max_attempts: 2 };
        let mut s = SessionState::default();
        for st in [Authenticating, Connecting, ConfiguringNetwork] {
            s.go(st).unwrap();
        }
        s.mark_connected(full_evidence()).unwrap();

        // Link drops.
        assert_eq!(s.begin_reconnect(&p, 1.0).unwrap(), Some(Duration::from_secs(1)));
        s.go(Connecting).unwrap();
        s.fail("server closed connection").unwrap();
        assert_eq!(s.begin_reconnect(&p, 1.0).unwrap(), Some(Duration::from_secs(2)));
        s.go(Connecting).unwrap();
        s.fail("timeout").unwrap();
        assert_eq!(s.begin_reconnect(&p, 1.0).unwrap(), None, "limit of 2 reached");
        assert_eq!(s.state(), Failed);
        assert_eq!(s.last_error(), Some("timeout"));

        // A manual connect after failure succeeds and resets the counter.
        s.go(Authenticating).unwrap();
        s.go(Connecting).unwrap();
        s.go(ConfiguringNetwork).unwrap();
        s.mark_connected(full_evidence()).unwrap();
        assert_eq!(s.attempts(), 0);
        assert!(s.last_error().is_none());
    }

    #[test]
    fn reconnect_disabled_fails_immediately() {
        let p = ReconnectSettings { enabled: false, ..Default::default() };
        let mut s = SessionState::default();
        for st in [Authenticating, Connecting, ConfiguringNetwork] {
            s.go(st).unwrap();
        }
        s.mark_connected(full_evidence()).unwrap();
        assert_eq!(s.begin_reconnect(&p, 1.0).unwrap(), None);
        assert_eq!(s.state(), Failed);
    }
}
