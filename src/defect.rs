//! The wording of a malformed event's R5 threat, shared by the modules that
//! decide threats from event fields ([`crate::sysmon`], [`crate::settings`],
//! [`crate::logins`]). A defect word is bounded and stable, so a storm of
//! malformed events folds into one bucket instead of opening one per value.

use std::fmt;

/// Shared missing, repeated and invalid reasons for classification defects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefectReason {
    Missing,
    Repeated,
    Invalid,
}

impl fmt::Display for DefectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "missing",
            Self::Repeated => "repeated",
            Self::Invalid => "invalid",
        })
    }
}

/// Stable wording for malformed event threats. Each event family keeps its
/// contract-defined namespace, so defects remain distinct across kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Defect {
    PrefixedField {
        prefix: &'static str,
        field: &'static str,
        reason: DefectReason,
    },
    BurstField {
        field: &'static str,
        reason: DefectReason,
    },
    LogonTypeField(DefectReason),
    OtherLogonType(u32),
    Both5007ValuesEmpty,
}

impl Defect {
    pub(crate) const fn prefixed_field(
        prefix: &'static str,
        field: &'static str,
        reason: DefectReason,
    ) -> Self {
        Self::PrefixedField {
            prefix,
            field,
            reason,
        }
    }

    pub(crate) const fn burst(field: &'static str, reason: DefectReason) -> Self {
        Self::BurstField { field, reason }
    }

    pub(crate) const fn logon_type(reason: DefectReason) -> Self {
        Self::LogonTypeField(reason)
    }

    pub(crate) const fn other_logon_type(value: u32) -> Self {
        Self::OtherLogonType(value)
    }
}

impl fmt::Display for Defect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrefixedField {
                prefix,
                field,
                reason,
            } => write!(f, "defect: {prefix}{field} {reason}"),
            Self::BurstField { field, reason } => write!(f, "burst {field} {reason}"),
            Self::LogonTypeField(reason) => write!(f, "LogonType {reason}"),
            Self::OtherLogonType(value) => write!(f, "type {value}"),
            Self::Both5007ValuesEmpty => f.write_str("defect: 5007 both values empty"),
        }
    }
}
