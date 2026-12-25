//! The watcher's operational intervals and retained-output limits.
//!
//! One production value owns the decisions shared by its components. The
//! receiver's data-lock wait remains owned by `data`, which is shared with
//! the receiver and has a different responsibility.

use std::time::Duration;

#[derive(Clone, Copy)]
pub(super) struct Tuning {
    pub(super) mail_retry_min: Duration,
    pub(super) mail_retry_max: Duration,
    /// Spacing of SMTP login checks while no mail is owed and none failed.
    pub(super) mail_check_interval: Duration,
    pub(super) shutdown_wait: Duration,
    /// How long after a failed state write the next try is due.
    pub(super) save_retry: Duration,
    /// Least time from one accepted mail about failing state writes to the
    /// making of the next.
    pub(super) unsaved_mail_interval: Duration,
    /// Elapsed failures required for an outage without a degraded answer.
    pub(super) probe_confirm: Duration,
    /// Probe start spacing while the receiver is healthy.
    pub(super) probe_healthy: Duration,
    pub(super) probe_watchful: Duration,
    pub(super) probe_request_bound: Duration,
    pub(super) probe_answer_bytes: u64,
    pub(super) health_problem_count: usize,
    pub(super) smtp_operation_bound: Duration,
    pub(super) smtp_deadline: Duration,
    pub(super) mail_outbox_cap: usize,
    pub(super) incident_seen_cap: usize,
    pub(super) incident_what_bytes: usize,
    pub(super) incident_mail_bytes: usize,
}

pub(super) const DEFAULT: Tuning = Tuning {
    mail_retry_min: Duration::from_secs(30),
    mail_retry_max: Duration::from_secs(30 * crate::time::SECONDS_PER_MINUTE.unsigned_abs()),
    mail_check_interval: Duration::from_secs(crate::time::SECONDS_PER_DAY.unsigned_abs()),
    shutdown_wait: Duration::from_secs(2),
    save_retry: Duration::from_secs(30),
    unsaved_mail_interval: Duration::from_secs(crate::time::SECONDS_PER_DAY.unsigned_abs()),
    probe_confirm: Duration::from_secs(120),
    probe_healthy: Duration::from_secs(120),
    probe_watchful: Duration::from_secs(30),
    probe_request_bound: Duration::from_secs(30),
    probe_answer_bytes: 64 * 1024,
    health_problem_count: 8,
    smtp_operation_bound: Duration::from_secs(30),
    smtp_deadline: Duration::from_secs(120),
    mail_outbox_cap: 20,
    incident_seen_cap: 10,
    incident_what_bytes: 4 * 1024,
    incident_mail_bytes: 2 * 1024,
};

const _: () = {
    assert!(
        DEFAULT.probe_healthy.as_nanos() + DEFAULT.probe_request_bound.as_nanos()
            < crate::timing::SILENCE_MARGIN_NANOS
    );
    // A watchful probe should be due before an outage can be confirmed.
    assert!(DEFAULT.probe_watchful.as_nanos() < DEFAULT.probe_confirm.as_nanos());
};
