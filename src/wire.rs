//! Wire values that the receiver and the compiled Windows sender must agree
//! on (`reference/protocol.md`). The sender compiles this file into itself
//! by path, so it uses nothing but `core`: no crate items, no dependencies,
//! and no links to either crate's items. The receiver's `contract` module
//! re-exports it.

/// One mebibyte, in bytes.
pub(crate) const MIB: usize = 1 << 20;

/// Maximum UTF-8 body size for events, heartbeats, Linux reports and
/// machine notes. Claims have their own smaller limit.
pub(crate) const BODY_MAX: usize = MIB;

/// Maximum number of events accepted in one `POST /v1/events` body.
pub(crate) const EVENTS_MAX: usize = 500;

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

/// Channel and provider spellings used as event identities. Wire fixtures
/// may spell them independently to exercise the other side of the contract.
pub(crate) mod channels {
    pub(crate) const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
    pub(crate) const DEFENDER_PROVIDER: &str = "Microsoft-Windows-Windows Defender";
    pub(crate) const EVENTLOG_PROVIDER: &str = "Microsoft-Windows-Eventlog";
    pub(crate) const SENDER: &str = "kvakk-sender";
    pub(crate) const SECURITY: &str = "Security";
    pub(crate) const SYSTEM: &str = "System";
    pub(crate) const APPLICATION: &str = "Application";
    pub(crate) const AUDITING_PROVIDER: &str = "Microsoft-Windows-Security-Auditing";
    pub(crate) const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
    pub(crate) const SYSMON_PROVIDER: &str = "Microsoft-Windows-Sysmon";
    pub(crate) const SCM_PROVIDER: &str = "Service Control Manager";
    pub(crate) const FIREWALL_CHANNEL: &str =
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
    pub(crate) const FIREWALL_PROVIDER: &str =
        "Microsoft-Windows-Windows Firewall With Advanced Security";
}
