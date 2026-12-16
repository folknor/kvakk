//! Fixed values from the sender contract, shared by its implementation.
//!
//! Only values several modules must agree on live here. A classification
//! value with one consumer (a logon type, a burst milestone, a signature
//! age) stays beside the rule that reads it, citing its contract section,
//! so the number and its meaning are read together.

/// One mebibyte, in bytes.
pub(crate) const MIB: usize = 1 << 20;

/// Maximum UTF-8 body size accepted by either `POST` endpoint.
pub(crate) const BODY_MAX: usize = MIB;

/// Maximum number of events accepted in one `POST /v1/events` body.
pub(crate) const EVENTS_MAX: usize = 500;

/// Path of the sender API, including its trailing slash.
pub(crate) const API_PREFIX: &str = "/v1/";

/// Byte classes shared by wire fields whose alphabets overlap.
pub(crate) fn is_token_hex_byte(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// Unpadded base64url tokens and post ids use the same ASCII alphabet.
pub(crate) fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The longest host name, in bytes: a DNS label's limit.
pub(crate) const HOST_NAME_MAX: usize = 63;

/// Whether `name` is a host name as the sender contract defines it: a DNS
/// label of 1 to [`HOST_NAME_MAX`] ASCII letters, digits and hyphens, not
/// starting or ending with a hyphen.
pub(crate) fn is_host_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=HOST_NAME_MAX).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
}

/// SMTP server names accepted by the watcher config.
pub(crate) fn is_server_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.'
}

/// The result of the receiver's health checks, evaluated for each answer.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Health {
    Ok,
    Degraded,
}

/// A heartbeat's optional `mail` member: the watcher's mail path to the
/// owner (`reference/protocol.md`, "POST heartbeat"). Windows senders omit it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mail {
    /// A send succeeded since the watcher started and no failure is held.
    Ok,
    /// Only a check (connect, TLS, login, NOOP) has succeeded since the
    /// watcher started: nothing is known of a send.
    CheckOk,
    CheckFailed,
    SendFailed,
}

impl Mail {
    pub(crate) const fn wire(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::CheckOk => "check-ok",
            Self::CheckFailed => "check-failed",
            Self::SendFailed => "send-failed",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        [Self::Ok, Self::CheckOk, Self::CheckFailed, Self::SendFailed]
            .into_iter()
            .find(|m| m.wire() == s)
    }
}

#[cfg(test)]
mod tests {
    use super::Mail;

    #[test]
    fn mail_serializes_as_its_wire_spelling() {
        for m in [Mail::Ok, Mail::CheckOk, Mail::CheckFailed, Mail::SendFailed] {
            assert_eq!(serde_json::to_value(m).ok(), Some(m.wire().into()));
        }
    }
}

/// A successful storage answer that also reports receiver health.
/// The watcher reads problems separately from the acknowledgment because
/// missing or unusable descriptions do not invalidate the health status.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct HeartbeatAnswer<P> {
    pub(crate) ok: bool,
    pub(crate) id: String,
    pub(crate) health: Health,
    #[serde(default)]
    pub(crate) problems: P,
    /// The posting host's mail alerts still open after this heartbeat
    /// (`check-failed`, `send-failed`), so a watcher whose own state no
    /// longer shows a failure learns that the receiver still holds one. Always
    /// present on a heartbeat answer: absent is not evidence of a clear.
    pub(crate) mail_open: Vec<Mail>,
}

/// Fixed problem descriptions that the watcher can safely quote. An
/// unrecognized description could contain credentials or other peer data.
pub(crate) mod health_problem {
    pub(crate) const STORE: &str = "kvakk cannot store posts";
    pub(crate) const DIGEST: &str = "the daily digest was too large to store";
    pub(crate) const REFUSAL: &str = "a refused request went unrecorded, and its alert with it";
    pub(crate) const COLLISION: &str =
        "two ntfy messages got the same id; one may not have reached the phone";
    pub(crate) const TAILNET_UNBOUND: &str = "kvakk's tailnet listener is not bound";
    pub(crate) const TAILNET_LOOKUP: &str = "kvakk cannot identify tailnet peers";
}

/// Channel and provider spellings used as event identities. Wire fixtures
/// may spell them independently to exercise the sender's side of the contract.
pub(crate) mod channels {
    pub(crate) const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
    pub(crate) const DEFENDER_PROVIDER: &str = "Microsoft-Windows-Windows Defender";
    pub(crate) const EVENTLOG_PROVIDER: &str = "Microsoft-Windows-Eventlog";
    pub(crate) const SENDER: &str = "kvakk-sender";
    pub(crate) const SECURITY: &str = "Security";
    pub(crate) const SYSTEM: &str = "System";
    pub(crate) const AUDITING_PROVIDER: &str = "Microsoft-Windows-Security-Auditing";
    pub(crate) const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
    pub(crate) const SYSMON_PROVIDER: &str = "Microsoft-Windows-Sysmon";
    pub(crate) const SCM_PROVIDER: &str = "Service Control Manager";
    pub(crate) const FIREWALL_CHANNEL: &str =
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
    pub(crate) const FIREWALL_PROVIDER: &str =
        "Microsoft-Windows-Windows Firewall With Advanced Security";
}
