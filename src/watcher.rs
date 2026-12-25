//! The watcher (requirements R9): kvakk on a separate host, watching the
//! receiver. The watcher initiates the probes, so the receiver needs no
//! route into the tailnet.
//!
//! It posts a fresh heartbeat to the receiver as its own configured host
//! ([`probe`]), every two minutes while the receiver is healthy and every
//! 30 seconds while it is not, so the receiver's dead-man covers the watcher like
//! any server. The answer carries the receiver's health; [`judge`] decides
//! when that amounts to an incident, and the owner gets one mail when it
//! opens, one when it closes and one when an alert comes to wait for the phone
//! in between ([`mail`]), sent through SMTP so the watcher can
//! report a failure without the receiver's ntfy connection. It serves nothing, receives no
//! posts, publishes nothing to ntfy and keeps no store: what it must not
//! forget across a restart is the open incident and the mails it still
//! owes ([`state`]).
//!
//! Probing and mailing run on blocking threads, one of each at a time, and
//! one task owns the state and orders every change to it. A slow mail server
//! never delays a probe, so heartbeats and probes for receiver recovery continue
//! while a mail is retried.
//!
//! Mail that cannot reach the owner must not go unnoticed while the
//! heartbeats still reach the receiver. A failed send, or a failed login check
//! (at start, then daily while nothing is owed, and on the retry backoff
//! while it fails), is held durably as a fault, and every heartbeat reports
//! it as `mail` `check-failed` or `send-failed`, which the receiver alerts on
//! through ntfy at critical. Only a later success clears it
//! ([`state::Fault`]). With none held, `mail` says only what this run has
//! proved (`ok` after a send, `check-ok` after only a check), so whatever
//! clears an alert at the receiver is evidence of the kind that failed. Every
//! failure is also counted durably, and its kind is listed in each
//! heartbeat's `mail_failed` until kvakk answers one that carried it, so a
//! failure cleared before any heartbeat reported it still reaches the
//! owner ([`state::Report`]). Nothing on disk ever reports `ok`, so a send
//! alert left open with nothing owed (a send that recovered just before a
//! restart, which kvakk's answer reveals in `mail_open`, or a send fault
//! held with an empty outbox) is ended by a proving mail to the owner, on
//! its own backoff ([`state::State::wants_proof`]). A mistyped recipient that the server accepts
//! and bounces is beyond what the watcher can see.
//!
//! The watcher's clock must be within the contract's two minutes of
//! the receiver's clock (NTP), or its heartbeats are never fresh: the
//! receiver then reports the watcher silent while the watcher sees healthy answers.
//!
//! # Running the watcher
//!
//! Install kvakk on the watcher host (`brokkr install` installs it to
//! `~/.cargo/bin/kvakk`). The watcher needs its config at
//! `~/.local/share/kvakk/config.toml` ([`dir`]) and runs as `kvakk --watcher`. That directory is found from `HOME` alone, whatever the
//! working directory, by the watcher, by `kvakk --status --watcher` and by
//! `kvakk deploy`; the hook and the unit must therefore see the same `HOME`
//! (both get the account's by default). As the account that owns the
//! service:
//!
//! ```text
//! mkdir -p ~/.local/share/kvakk/data
//! chmod 700 ~/.local/share/kvakk
//! $EDITOR ~/.local/share/kvakk/config.toml
//! chmod 600 ~/.local/share/kvakk/config.toml
//! ```
//!
//! The mail settings below use Gmail as an example of an implicit-TLS SMTP relay.
//!
//! ```toml
//! [watcher]
//! url = "https://kvakk.example.org/v1/"
//! host = "watcher-01"
//! token = "<watcher-01's token from the receiver config>"
//!
//! [mail]
//! server = "smtp.gmail.com"
//! user = "<the Gmail address>"
//! password = "<its app password>"
//! to = "<the owner's address>"
//! ```
//!
//! In the receiver config, watcher-01 is a `[[host]]` with that token and
//! `defender = false`. The unit, `~/.config/systemd/user/kvakk.service`:
//!
//! ```text
//! [Unit]
//! Description=kvakk watcher
//!
//! [Service]
//! Type=notify
//! ExecStart=%h/.cargo/bin/kvakk --watcher
//! Restart=on-failure
//! RestartSec=30
//! TimeoutStartSec=60
//! TimeoutStopSec=10
//!
//! [Install]
//! WantedBy=default.target
//! ```
//!
//! ```text
//! sudo loginctl enable-linger "$(id -un)"
//! systemctl --user daemon-reload
//! systemctl --user enable --now kvakk
//! journalctl --user -u kvakk
//! ```
//!
//! `Type=notify`: kvakk reports ready once its config, lock, state, clients
//! and signal handling are in place, before its first probe, so a start
//! succeeds while the receiver is down. `kvakk --status --watcher` shows the
//! local state. A fleet installer can run `kvakk deploy` after installing
//! the binary. The hook restarts the watcher when its unit is `active`,
//! `reloading` or `failed`, and leaves an inactive unit stopped. To pause
//! it, run `systemctl --user stop kvakk`; installs leave it stopped. The
//! hook does nothing on the other hosts ([`crate::deploy`]).
//! To retire the watcher, `systemctl --user disable --now kvakk` before
//! removing the config: removing the config alone leaves a running watcher
//! running.
//!
//! # Fixed by design
//!
//! The root `$HOME/.local/share/kvakk` and the unit name above are not
//! configurable. The root cannot live in the config, which is found
//! inside it, and the watcher, `kvakk --status --watcher` and `kvakk
//! deploy` (run from a hook with a stripped environment) must all reach it
//! with no shared input but the account's absolute `HOME`; an override seen
//! by one and not another would split the state or make the hook report no
//! watcher. So there is one watcher per root: the lock follows the data
//! directory. To move the state, symlink the root (it moves `config.toml`
//! and `data/` together); to run another watcher, use another service
//! account with its own `HOME`. The unit name and `Type=notify` are the
//! contract of the built-in hook only, which restarts that unit in the
//! calling account's user manager: the operator reserves that name for
//! the watcher there, and may expose a preferred name through a systemd
//! alias. The hook checks the unit's load state and type, not that it runs
//! this watcher. A system unit or another supervisor can run `kvakk
//! --watcher` with the service account's `HOME` and manage restarts itself
//! (the watcher starts without `NOTIFY_SOCKET`); it then does not use the
//! hook.

mod judge;
mod mail;
mod probe;
pub(crate) mod state;
mod tuning;

use std::{sync::Arc, time::Duration};

use tokio::time::Instant;

use crate::{config, data, entropy, shutdown, time};

/// The coordinator's one view of the receiver: posts a heartbeat, carrying
/// the mail path's state as `mail` and `mail_failed`, and judges the
/// answer. A trait so the coordinator's schedule can be tested on paused
/// time without a network.
trait Probe: Send + Sync + 'static {
    fn probe(&self, report: &state::Report) -> probe::ProbeResult;
}

impl Probe for probe::Prober {
    fn probe(&self, report: &state::Report) -> probe::ProbeResult {
        Self::probe(self, report, entropy::hex)
    }
}

/// The coordinator's one view of SMTP: a send and a login check, each on a
/// connection of its own. A trait for the same reason as [`Probe`].
trait MailTransport: Send + Sync + 'static {
    fn send(&self, mail: &state::Mail) -> Result<(), String>;
    fn check(&self) -> Result<(), String>;
}

impl MailTransport for mail::Mailer {
    fn send(&self, mail: &state::Mail) -> Result<(), String> {
        Self::send(self, mail)
    }

    fn check(&self) -> Result<(), String> {
        Self::check(self)
    }
}

/// The watcher's root under the account's absolute `HOME`
/// ([`crate::shutdown::home`]): its `config.toml` and `data/`.
pub(crate) fn dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".local/share/kvakk")
}

/// Runs the watcher until told to stop.
pub(crate) fn run(root: data::Root, config: &config::Watcher) -> Result<(), String> {
    // The process environment is read once, at startup.
    let notify = std::env::var_os("NOTIFY_SOCKET");
    let _lock = data::lock(&root)?;
    let mut state = state::State::load(&root)?;
    let tuning = tuning::DEFAULT;
    let prober = Arc::new(probe::Prober::new(config, tuning)?);
    // An unavailable SMTP relay must not stop probes or heartbeats. Failed
    // mail stays in the durable outbox and is retried; the failure itself
    // is held as the state's fault and reported on every heartbeat.
    let mailer = Arc::new(mail::Mailer::new(config.mail(), tuning)?);
    let who = judge::Who {
        host: config.host().to_owned(),
        url: config.url(),
    };
    let mut retargeted = None;
    let mut dropped_owed = None;
    if let Some(i) = state.incident.take_if(|i| i.url != who.url) {
        let wall = time::now();
        retargeted = Some((time::show(wall), i.url.clone(), who.url.clone()));
        dropped_owed = queue_mail(
            &mut state,
            mail::mail(judge::retarget(&i, wall, &who), wall, &entropy::hex()?),
            tuning,
        );
    }
    // Written before ready: a state that cannot be saved fails the start,
    // rather than letting every restart probe, see a failure, die saving
    // it, and still keep the watcher current at the receiver.
    state.save(&root)?;
    if let Some((at, old_url, new_url)) = retargeted {
        crate::log::warning!("watcher", "retargeted at {at} from {old_url} to {new_url}");
    }
    log_queue_drop(dropped_owed);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    let result = runtime.block_on(async {
        let stop = shutdown::watch_signals().map_err(|e| format!("cannot watch signals: {e}"))?;
        ready(notify.as_deref())?;
        crate::log::info!(
            "watcher",
            "started: {} mails owed, incident {}",
            state.owed(),
            if state.incident.is_some() {
                "open"
            } else {
                "none"
            }
        );
        let mut w = Watch {
            root,
            judge: judge::Judge::new(tuning),
            state,
            who,
            tuning,
            next_probe: Instant::now(),
            // Retry persisted mail immediately on startup. An install restart
            // can shorten one outstanding wait, after which failures back off
            // from 30 seconds again. The retry timer need not be durable:
            // the queue and the exact mail to resend already are.
            next_mail: Instant::now(),
            retry: tuning.mail_retry_min,
            // A login check at start finds a bad app password before an
            // incident needs it; owed mail goes first and, sent, proves it.
            next_check: Instant::now(),
            check_retry: tuning.mail_retry_min,
            next_proof: Instant::now(),
            proof_retry: tuning.mail_retry_min,
        };
        w.coordinate(&prober, &mailer, stop).await
    });
    // A probe or a send may still be on its thread; neither must keep the
    // process alive. An unfinished send stays owed. If SMTP accepted it
    // before we recorded success, the next start may send a duplicate.
    runtime.shutdown_timeout(tuning.shutdown_wait);
    if result.is_ok() {
        crate::log::info!("watcher", "stopped");
    }
    result
}

/// Queues a mail and returns the owed count if this makes the outbox drop one.
fn queue_mail(
    state: &mut state::State,
    mail: state::Mail,
    tuning: tuning::Tuning,
) -> Option<usize> {
    let owed = state.owed();
    state.push(mail, tuning);
    (owed >= tuning.mail_outbox_cap).then_some(owed)
}

/// Logs an outbox overflow after the state containing the drop has been saved.
fn log_queue_drop(owed: Option<usize>) {
    if let Some(owed) = owed {
        crate::log::warning!(
            "watcher",
            "mail outbox at cap with {owed} owed; oldest waiting mail dropped"
        );
    }
}

struct Watch {
    root: data::Root,
    judge: judge::Judge,
    state: state::State,
    who: judge::Who,
    tuning: tuning::Tuning,
    next_probe: Instant,
    next_mail: Instant,
    retry: Duration,
    /// When the next login check is due, while no mail is owed.
    next_check: Instant,
    check_retry: Duration,
    /// When the next proving send may start, while one is wanted
    /// ([`state::State::wants_proof`]); its own backoff, so neither a
    /// failed proof nor a failed check defers the other or owed mail.
    next_proof: Instant,
    proof_retry: Duration,
}

/// What the one mail worker is doing.
enum Job {
    Send {
        id: String,
        subject: String,
    },
    Check,
    /// A proving send, outside the outbox: a failed one is not owed.
    Prove,
}

impl Watch {
    async fn coordinate(
        &mut self,
        prober: &Arc<impl Probe>,
        mailer: &Arc<impl MailTransport>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), String> {
        let mut probing = None;
        let mut sending = None;
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            let now = Instant::now();
            if probing.is_none() && now >= self.next_probe {
                let prober = Arc::clone(prober);
                // Taken here, with every SMTP result so far recorded, and
                // returned with the answer, which acknowledges only it.
                let report = self.state.report();
                // The start is read on the worker, which sees the runtime's
                // clock: the protocol spaces probes from when each began.
                probing = Some(tokio::task::spawn_blocking(move || {
                    let started = Instant::now();
                    let result = prober.probe(&report);
                    (started, report, result)
                }));
            }
            if sending.is_none()
                && now >= self.next_mail
                && let Some(m) = self.state.prepare_head(&self.root)?
            {
                let job = Job::Send {
                    id: m.id.clone(),
                    subject: m.subject.clone(),
                };
                let mailer = Arc::clone(mailer);
                sending = Some((job, tokio::task::spawn_blocking(move || mailer.send(&m))));
            }
            if sending.is_none() && self.state.wants_proof() && now >= self.next_proof {
                let wall = time::now();
                // Drops stay owed for a mail of the outbox to report.
                let m = state::Mail {
                    reported_drops: Some(0),
                    ..mail::mail(judge::proof(wall, &self.who), wall, &entropy::hex()?)
                };
                let mailer = Arc::clone(mailer);
                sending = Some((
                    Job::Prove,
                    tokio::task::spawn_blocking(move || mailer.send(&m)),
                ));
            }
            if sending.is_none() && self.state.owed() == 0 && now >= self.next_check {
                let mailer = Arc::clone(mailer);
                sending = Some((
                    Job::Check,
                    tokio::task::spawn_blocking(move || mailer.check()),
                ));
            }
            let wake = self.wake(now, probing.is_none(), sending.is_none());
            let active_probe = probing.as_mut();
            let active_mail = sending.as_mut();
            tokio::select! {
                () = shutdown::stopped(&mut stop) => return Ok(()),
                Some(result) = async move { Some(active_probe?.await) } => {
                    probing = None;
                    let (started, report, verdict) = match result {
                        Ok((started, report, verdict)) => (started, Some(report), verdict),
                        Err(_) => {
                            let reason = "the watcher probe task failed";
                            let failed = probe::ProbeResult::Failed {
                                what: reason.to_owned(),
                                mail: "the watcher could not complete a probe".to_owned(),
                            };
                            (Instant::now(), None, failed)
                        }
                    };
                    self.probed(started, report.as_ref(), verdict)?;
                }
                Some(result) = async move {
                    let (_, task) = active_mail?;
                    Some(task.await)
                } => {
                    // A task failure leaves SMTP acceptance uncertain. Keep
                    // the same durable mail and back off as for a send error.
                    let result = result.unwrap_or_else(|e| Err(format!("SMTP task failed: {e}")));
                    if let Some((job, _)) = sending.take() {
                        match job {
                            Job::Send { id, subject } => self.mailed(&id, &subject, result)?,
                            Job::Check => self.checked(result)?,
                            Job::Prove => self.proved(result)?,
                        }
                    }
                }
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    /// When the loop next has something to start.
    fn wake(&self, now: Instant, probe_idle: bool, mail_idle: bool) -> Instant {
        // Mail retries and receiver probes deliberately use separate
        // schedules: SMTP backs off when the mail service fails, while the
        // judge sets probe spacing from receiver health so mail trouble never
        // delays heartbeats. The retry maximum intentionally doubles as the
        // event loop's idle sleep ceiling while a worker is still in flight,
        // so the coordinator periodically rechecks its state.
        let mut wake = now + self.tuning.mail_retry_max;
        if probe_idle {
            wake = wake.min(self.next_probe);
        }
        if mail_idle && self.state.can_start_mail() {
            wake = wake.min(self.next_mail);
        }
        if mail_idle && self.state.owed() == 0 {
            wake = wake.min(self.next_check);
        }
        if mail_idle && self.state.wants_proof() {
            wake = wake.min(self.next_proof);
        }
        wake
    }

    /// `report` is what the heartbeat carried, none if its task failed.
    fn probed(
        &mut self,
        started: Instant,
        report: Option<&state::Report>,
        result: probe::ProbeResult,
    ) -> Result<(), String> {
        let (now, wall) = (Instant::now(), time::now());
        // kvakk's answer, healthy or degraded, means the heartbeat was
        // stored, and so were the failures it reported.
        let stored = !matches!(result, probe::ProbeResult::Failed { .. });
        let acknowledged = stored && report.is_some_and(|r| self.state.acknowledge(r));
        if let probe::ProbeResult::Healthy { send_open }
        | probe::ProbeResult::Degraded { send_open, .. } = result
        {
            self.state.receiver_answered(send_open);
        }
        let verdict = match result {
            probe::ProbeResult::Healthy { .. } => {
                crate::log::info!(
                    "watcher",
                    "probe at {}: receiver {} answered health ok",
                    time::show(wall),
                    self.who.url
                );
                judge::Verdict::Healthy
            }
            probe::ProbeResult::Degraded {
                what,
                mail,
                waiting,
                ..
            } => {
                crate::log::warning!(
                    "watcher",
                    "probe at {}: receiver {} reported degraded: {what}",
                    time::show(wall),
                    self.who.url
                );
                judge::Verdict::Degraded {
                    what,
                    mail,
                    waiting,
                }
            }
            probe::ProbeResult::Failed { what, mail } => {
                crate::log::warning!(
                    "watcher",
                    "probe at {}: no verified answer from receiver {}: {what}",
                    time::show(wall),
                    self.who.url
                );
                judge::Verdict::Failed { what, mail }
            }
        };
        let was_open = self.state.incident.is_some();
        let outcome = self.judge.observe(
            &mut self.state.incident,
            verdict,
            now.into_std(),
            wall,
            &self.who,
        );
        match outcome {
            judge::Outcome::Nothing if acknowledged => self.state.save(&self.root)?,
            judge::Outcome::Nothing => {}
            judge::Outcome::Changed => self.state.save(&self.root)?,
            judge::Outcome::Mail(draft) => {
                // The incident as observe left it.
                if self.state.incident.is_some() {
                    crate::log::warning!(
                        "watcher",
                        "incident {} at {} for receiver {}: {}",
                        if was_open { "worse" } else { "opened" },
                        time::show(wall),
                        self.who.url,
                        draft.subject
                    );
                } else {
                    crate::log::info!(
                        "watcher",
                        "incident closed at {} for receiver {}: {}",
                        time::show(wall),
                        self.who.url,
                        draft.subject
                    );
                }
                let m = mail::mail(draft, wall, &entropy::hex()?);
                let dropped_owed = queue_mail(&mut self.state, m, self.tuning);
                self.state.save(&self.root)?;
                log_queue_drop(dropped_owed);
            }
        }
        self.next_probe = started + self.judge.interval(self.state.incident.is_some());
        Ok(())
    }

    fn mailed(
        &mut self,
        id: &str,
        subject: &str,
        result: Result<(), String>,
    ) -> Result<(), String> {
        self.state.finish_mail(id, result.is_ok())?;
        let fault_changed = self
            .state
            .record_outcome(state::Fault::Send, result.is_ok());
        let now = Instant::now();
        match result {
            Ok(()) => {
                self.state.save(&self.root)?;
                self.retry = self.tuning.mail_retry_min;
                self.next_mail = now;
                // A send logs in on a fresh connection, as a check would.
                self.check_retry = self.tuning.mail_retry_min;
                self.next_check = now + self.tuning.mail_check_interval;
                if fault_changed {
                    crate::log::info!("watcher", "mail path working again");
                }
                crate::log::info!(
                    "watcher",
                    "mail {id} with subject {subject:?} accepted by SMTP; {} mails remain owed",
                    self.state.owed()
                );
            }
            Err(e) => {
                if fault_changed {
                    self.state.save(&self.root)?;
                }
                crate::log::warning!(
                    "watcher",
                    "mail {id} with subject {subject:?} failed; {} mails owed, retrying in {} s: {e}",
                    self.state.owed(),
                    self.retry.as_secs(),
                );
                self.next_mail = now + self.retry;
                self.retry = (self.retry * 2).min(self.tuning.mail_retry_max);
            }
        }
        Ok(())
    }

    /// A proving send's result: a send like any other for the mail path's
    /// state, so success clears a held send fault and lets `mail` say `ok`,
    /// and failure is held and counted. Nothing was owed, so nothing is
    /// retired or kept; a failure backs off on the proof's own schedule.
    fn proved(&mut self, result: Result<(), String>) -> Result<(), String> {
        let fault_changed = self
            .state
            .record_outcome(state::Fault::Send, result.is_ok());
        if fault_changed {
            self.state.save(&self.root)?;
        }
        let now = Instant::now();
        match result {
            Ok(()) => {
                self.proof_retry = self.tuning.mail_retry_min;
                self.next_proof = now;
                self.check_retry = self.tuning.mail_retry_min;
                self.next_check = now + self.tuning.mail_check_interval;
                crate::log::info!("watcher", "proving mail accepted by SMTP");
            }
            Err(e) => {
                crate::log::warning!(
                    "watcher",
                    "proving mail failed, trying again in {} s: {e}",
                    self.proof_retry.as_secs(),
                );
                self.next_proof = now + self.proof_retry;
                self.proof_retry = (self.proof_retry * 2).min(self.tuning.mail_retry_max);
            }
        }
        Ok(())
    }

    /// A login check's result: schedules the next, on the mail backoff
    /// while it fails. Its own schedule, so a failed check never defers a
    /// mail that becomes owed meanwhile.
    fn checked(&mut self, result: Result<(), String>) -> Result<(), String> {
        let fault_changed = self
            .state
            .record_outcome(state::Fault::Check, result.is_ok());
        if fault_changed {
            self.state.save(&self.root)?;
        }
        let now = Instant::now();
        match result {
            Ok(()) => {
                self.check_retry = self.tuning.mail_retry_min;
                self.next_check = now + self.tuning.mail_check_interval;
                crate::log::info!("watcher", "mail login check passed");
            }
            Err(e) => {
                crate::log::warning!(
                    "watcher",
                    "mail login check failed, checking again in {} s: {e}",
                    self.check_retry.as_secs(),
                );
                self.next_check = now + self.check_retry;
                self.check_retry = (self.check_retry * 2).min(self.tuning.mail_retry_max);
            }
        }
        Ok(())
    }
}

/// Tells systemd the watcher is ready (`Type=notify`), when it runs under
/// it: `READY=1` to `socket`, the value of `NOTIFY_SOCKET` read at start: a
/// path or, with a leading `@`, an abstract socket name. A socket given that
/// cannot be told fails the start.
fn ready(socket: Option<&std::ffi::OsStr>) -> Result<(), String> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };
    let Some(path) = socket else {
        return Ok(());
    };
    let fail = |e: std::io::Error| format!("cannot notify systemd: {e}");
    let bytes = path.as_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(path),
    }
    .map_err(fail)?;
    let socket = UnixDatagram::unbound().map_err(fail)?;
    socket.send_to_addr(b"READY=1", &addr).map_err(fail)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_fit_the_envelope() {
        let a = entropy::hex().expect("id");
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, entropy::hex().expect("id"));
    }

    #[test]
    fn readiness_reaches_an_abstract_socket() {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixDatagram},
        };
        let name = format!("kvakk-test-{}", entropy::hex().expect("id"));
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("addr");
        let listener = UnixDatagram::bind_addr(&addr).expect("bind");
        let socket = std::ffi::OsString::from(format!("@{name}"));
        ready(Some(&socket)).expect("notify");
        assert!(ready(None).is_ok());
        let mut buf = [0u8; 16];
        let n = listener.recv(&mut buf).expect("recv");
        assert_eq!(&buf[..n], b"READY=1");
    }

    /// The coordinator on paused time, with scripted fakes at its two
    /// network edges. Every time is seconds since the test began.
    mod coordinator {
        use std::{
            collections::VecDeque,
            sync::{Mutex, mpsc},
        };

        use super::*;
        use crate::contract;

        /// Holds the first call until released, saying when it is entered.
        /// Bounded in real time, so a broken test fails instead of hanging.
        type Gate = Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>;

        fn pass(gate: &Gate) {
            let taken = gate.lock().expect("gate").take();
            if let Some((entered, release)) = taken {
                entered.send(()).expect("entered");
                release
                    .recv_timeout(Duration::from_secs(10))
                    .expect("released");
            }
        }

        /// Closes `gate`; returns its entered signal and its release.
        fn close(gate: &Gate) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            *gate.lock().expect("gate") = Some((entered_tx, release_rx));
            (entered_rx, release_tx)
        }

        struct Clock(Instant);

        impl Clock {
            fn at(&self) -> u64 {
                Instant::now().duration_since(self.0).as_secs()
            }
        }

        struct FakeProbe {
            clock: Clock,
            script: Mutex<VecDeque<probe::ProbeResult>>,
            /// When each probe ran, and whether it reported mail failing.
            calls: Mutex<Vec<(u64, bool)>>,
            /// What each probe reported in `mail_failed`.
            failed: Mutex<Vec<Vec<contract::Mail>>>,
            /// What each probe reported in `mail`.
            mail: Mutex<Vec<Option<contract::Mail>>>,
        }

        impl Probe for FakeProbe {
            fn probe(&self, report: &state::Report) -> probe::ProbeResult {
                let mail_failing = matches!(
                    report.mail,
                    Some(contract::Mail::CheckFailed | contract::Mail::SendFailed)
                );
                self.calls
                    .lock()
                    .expect("calls")
                    .push((self.clock.at(), mail_failing));
                held(&self.failed).push(report.failed.clone());
                held(&self.mail).push(report.mail);
                self.script
                    .lock()
                    .expect("script")
                    .pop_front()
                    .unwrap_or(probe::ProbeResult::Healthy { send_open: false })
            }
        }

        fn held<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
            m.lock().expect("fake lock")
        }

        fn saved(root: &data::Root) -> state::State {
            state::State::load(root).expect("load")
        }

        struct FakeMail {
            clock: Clock,
            root: data::Root,
            sends: Mutex<VecDeque<Result<(), String>>>,
            checks: Mutex<VecDeque<Result<(), String>>>,
            /// When each send ran, and its subject.
            sent: Mutex<Vec<(u64, String)>>,
            checked: Mutex<Vec<u64>>,
            send_gate: Gate,
            check_gate: Gate,
        }

        impl MailTransport for FakeMail {
            fn send(&self, mail: &state::Mail) -> Result<(), String> {
                // What is on disk when SMTP is asked: the same mail, with
                // its drop report already frozen.
                // A proving mail is outside the outbox.
                if !mail.subject.contains("mail to you works") {
                    assert_eq!(saved(&self.root).head(), Some(mail));
                }
                assert!(mail.reported_drops.is_some());
                held(&self.sent).push((self.clock.at(), mail.subject.clone()));
                pass(&self.send_gate);
                held(&self.sends).pop_front().unwrap_or(Ok(()))
            }

            fn check(&self) -> Result<(), String> {
                held(&self.checked).push(self.clock.at());
                pass(&self.check_gate);
                held(&self.checks).pop_front().unwrap_or(Ok(()))
            }
        }

        struct Rig {
            watch: Watch,
            probe: Arc<FakeProbe>,
            mail: Arc<FakeMail>,
        }

        fn failed() -> probe::ProbeResult {
            probe::ProbeResult::Failed {
                what: "no answer".to_owned(),
                mail: "no answer".to_owned(),
            }
        }

        fn degraded() -> probe::ProbeResult {
            probe::ProbeResult::Degraded {
                what: "store".to_owned(),
                mail: "store".to_owned(),
                send_open: false,
                waiting: None,
            }
        }

        fn open() -> probe::ProbeResult {
            probe::ProbeResult::Healthy { send_open: true }
        }

        fn err() -> Result<(), String> {
            Err("refused".to_owned())
        }

        /// A watcher as `run` starts it, everything due now. Call on the
        /// paused runtime.
        fn rig(
            name: &str,
            probes: Vec<probe::ProbeResult>,
            sends: Vec<Result<(), String>>,
            checks: Vec<Result<(), String>>,
        ) -> Rig {
            let dir = crate::journal::tests::dir(name);
            std::fs::create_dir(dir.join(data::DIR)).expect("data dir");
            let root = data::Root::at(&dir).expect("root");
            let now = Instant::now();
            let tuning = tuning::DEFAULT;
            Rig {
                watch: Watch {
                    root: root.clone(),
                    judge: judge::Judge::new(tuning),
                    state: state::State::default(),
                    who: judge::Who {
                        host: "watch-01".to_owned(),
                        url: "https://receiver.test/v1/".to_owned(),
                    },
                    tuning,
                    next_probe: now,
                    next_mail: now,
                    retry: tuning.mail_retry_min,
                    next_check: now,
                    check_retry: tuning.mail_retry_min,
                    next_proof: now,
                    proof_retry: tuning.mail_retry_min,
                },
                probe: Arc::new(FakeProbe {
                    clock: Clock(now),
                    script: Mutex::new(probes.into()),
                    calls: Mutex::new(Vec::new()),
                    failed: Mutex::new(Vec::new()),
                    mail: Mutex::new(Vec::new()),
                }),
                mail: Arc::new(FakeMail {
                    clock: Clock(now),
                    root,
                    sends: Mutex::new(sends.into()),
                    checks: Mutex::new(checks.into()),
                    sent: Mutex::new(Vec::new()),
                    checked: Mutex::new(Vec::new()),
                    send_gate: Mutex::new(None),
                    check_gate: Mutex::new(None),
                }),
            }
        }

        impl Rig {
            /// Runs the coordinator for `seconds` of paused time.
            async fn run(&mut self, seconds: u64) {
                let (_stop, rx) = tokio::sync::watch::channel(false);
                let ran = tokio::time::timeout(
                    Duration::from_secs(seconds),
                    self.watch.coordinate(&self.probe, &self.mail, rx),
                )
                .await;
                assert!(ran.is_err(), "the coordinator ended early: {ran:?}");
            }

            fn probes(&self) -> Vec<(u64, bool)> {
                self.probe.calls.lock().expect("calls").clone()
            }

            fn sends(&self) -> Vec<u64> {
                let sent = self.mail.sent.lock().expect("sent");
                sent.iter().map(|(t, _)| *t).collect()
            }

            fn checks(&self) -> Vec<u64> {
                self.mail.checked.lock().expect("checked").clone()
            }
        }

        /// Spins the runtime without moving its clock until `what` holds.
        async fn until(what: impl Fn() -> bool) {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            while !what() {
                assert!(std::time::Instant::now() < end, "timed out waiting");
                tokio::task::yield_now().await;
            }
        }

        #[tokio::test(start_paused = true)]
        async fn probes_are_spaced_by_health_and_an_outage_confirms_on_time() {
            let mut r = rig(
                "watch-cadence",
                vec![
                    probe::ProbeResult::Healthy { send_open: false },
                    failed(),
                    failed(),
                    failed(),
                    failed(),
                    failed(),
                ],
                vec![],
                vec![],
            );
            r.run(421).await;
            let times: Vec<u64> = r.probes().iter().map(|(t, _)| *t).collect();
            // Healthy: two minutes. Suspect or open: 30 s. Two healthy
            // answers close it, then two minutes again.
            assert_eq!(times, [0, 120, 150, 180, 210, 240, 270, 300, 420]);
            // Unverified failures open the incident only once two minutes
            // of them have passed on the monotonic clock: at 240, not before.
            let sent = r.mail.sent.lock().expect("sent").clone();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0].0, 240);
            assert!(sent[0].1.contains("cannot verify"));
            assert_eq!(sent[1].0, 300);
            assert!(sent[1].1.contains("answers ok again"));
            // One check at start; each successful send pushes the next a day out.
            assert_eq!(r.checks(), [0]);
            assert_eq!(r.watch.state.owed(), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn mail_retries_double_to_the_cap_and_reset_after_a_success() {
            let mut sends = vec![err(); 8];
            sends.extend([Ok(()), err(), Ok(())]);
            let mut r = rig("watch-backoff", vec![degraded()], sends, vec![]);
            r.run(5521).await;
            // 30, 60 and on, doubling to the 30 minute cap. The success at
            // 5490 sends the closing mail at once, and its failure waits a
            // fresh 30 s.
            assert_eq!(
                r.sends(),
                [0, 30, 90, 210, 450, 930, 1890, 3690, 5490, 5490, 5520]
            );
            // The start check ran before anything was owed; none while owed.
            assert_eq!(r.checks(), [0]);
            // The send fault rides every heartbeat until a send succeeds.
            let probes = r.probes();
            assert_eq!(probes[0], (0, false));
            assert!(
                probes
                    .iter()
                    .filter(|(t, _)| (1..5490).contains(t))
                    .all(|(_, failing)| *failing)
            );
            assert!(probes.len() > 2);
            assert_eq!(r.watch.state.fault(), None);
        }

        #[tokio::test(start_paused = true)]
        async fn a_failing_check_backs_off_and_a_passing_one_waits_a_day() {
            let mut r = rig("watch-check", vec![], vec![], vec![err(), err(), Ok(())]);
            r.run(86_491).await;
            assert_eq!(r.checks(), [0, 30, 90, 86_490]);
            assert!(r.sends().is_empty());
            // The check fault reached the heartbeat until the check passed.
            let probes = r.probes();
            assert_eq!(probes[0], (0, false));
            assert!(probes.iter().filter(|(t, _)| *t > 90).all(|(_, f)| !*f));
        }

        #[tokio::test(start_paused = true)]
        async fn a_check_passing_on_its_retry_is_never_reported() {
            // A boot whose network is not up yet (kvakk#29).
            let mut r = rig(
                "watch-check-retry",
                vec![failed(), failed()],
                vec![],
                vec![err(), Ok(())],
            );
            r.run(391).await;
            assert_eq!(r.checks(), [0, 30]);
            assert!(r.probes().iter().all(|(_, failing)| !*failing));
            assert!(held(&r.probe.failed).iter().all(Vec::is_empty));
            assert_eq!(saved(&r.watch.root).fault(), None);
        }

        #[tokio::test(start_paused = true)]
        async fn a_check_failing_between_heartbeats_is_reported_until_stored() {
            // The first three probes go unanswered, so only the fourth is
            // stored. The second check, after the probe at 30, confirms the
            // failure.
            let mut r = rig(
                "watch-check-between",
                vec![failed(), failed(), failed()],
                vec![],
                vec![err(), err(), Ok(())],
            );
            r.run(391).await;
            assert_eq!(r.checks(), [0, 30, 90]);
            let times: Vec<u64> = r.probes().iter().map(|(t, _)| *t).collect();
            assert_eq!(times[..5], [0, 30, 60, 90, 210]);
            let failed = held(&r.probe.failed).clone();
            // Built before the check failure was confirmed; then owed
            // through every unanswered heartbeat, and the answered one,
            // never after.
            assert!(failed[..2].iter().all(Vec::is_empty));
            assert_eq!(failed[2], [contract::Mail::CheckFailed]);
            assert_eq!(failed[3], [contract::Mail::CheckFailed]);
            assert!(failed[4..].iter().all(Vec::is_empty));
            assert!(saved(&r.watch.root).report().failed.is_empty());
        }

        #[tokio::test(start_paused = true)]
        async fn mail_owed_during_a_check_waits_for_it_and_then_goes_at_once() {
            let mut r = rig("watch-check-held", vec![degraded()], vec![], vec![err()]);
            let (entered, release) = close(&r.mail.check_gate);
            let root = r.watch.root.clone();
            let (stop, rx) = tokio::sync::watch::channel(false);
            let mail = Arc::clone(&r.mail);
            let driver = async {
                until(|| entered.try_recv().is_ok()).await;
                // The degraded probe queues the opening mail, saved, while
                // the check still holds the one SMTP worker.
                until(|| state::State::load(&root).expect("load").owed() == 1).await;
                assert!(mail.sent.lock().expect("sent").is_empty());
                release.send(()).expect("release");
                until(|| !mail.sent.lock().expect("sent").is_empty()).await;
                stop.send(true).expect("stop");
            };
            let (ran, ()) = tokio::join!(r.watch.coordinate(&r.probe, &r.mail, rx), driver);
            ran.expect("coordinate");
            // The failed check does not defer the owed mail.
            assert_eq!(r.sends(), [0]);
            assert_eq!(r.checks(), [0]);
        }

        #[tokio::test(start_paused = true)]
        async fn a_send_alert_the_receiver_holds_open_gets_one_proof_per_run() {
            // A restarted watcher: nothing held, nothing proved, nothing
            // owed. The receiver still holds a send alert open, and keeps
            // answering so (its heartbeats not becoming current) after the
            // proof: one proving mail, then `ok` on every heartbeat.
            let mut r = rig(
                "watch-proof-open",
                vec![open(), open(), open()],
                vec![],
                vec![],
            );
            r.run(361).await;
            let sent = held(&r.mail.sent).clone();
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].0, 0);
            assert!(sent[0].1.contains("mail to you works"));
            assert!(r.watch.state.report().mail == Some(contract::Mail::Ok));
            let mails = held(&r.probe.mail).clone();
            assert_eq!(mails[0], None);
            assert!(mails[1..].iter().all(|m| *m == Some(contract::Mail::Ok)));
            assert_eq!(r.watch.state.owed(), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn a_held_send_fault_with_nothing_owed_is_proved_on_its_own_backoff() {
            let mut r = rig("watch-proof-fault", vec![], vec![err(), Ok(())], vec![]);
            assert!(r.watch.state.record_outcome(state::Fault::Send, false));
            r.run(121).await;
            assert_eq!(r.sends(), [0, 30]);
            // The login check still ran at start; it could not clear a send.
            assert_eq!(r.checks(), [0]);
            assert_eq!(r.watch.state.fault(), None);
            assert_eq!(saved(&r.watch.root).fault(), None);
            let mails = held(&r.probe.mail).clone();
            assert_eq!(
                mails,
                [Some(contract::Mail::SendFailed), Some(contract::Mail::Ok)]
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_held_send_never_delays_a_probe() {
            let mut r = rig("watch-send-held", vec![degraded()], vec![], vec![]);
            let (entered, release) = close(&r.mail.send_gate);
            let (stop, rx) = tokio::sync::watch::channel(false);
            let probe = Arc::clone(&r.probe);
            let driver = async {
                until(|| entered.try_recv().is_ok()).await;
                // The held send inhibits auto-advance; move the clock by hand.
                tokio::time::advance(Duration::from_secs(31)).await;
                until(|| probe.calls.lock().expect("calls").len() == 2).await;
                tokio::time::advance(Duration::from_secs(30)).await;
                until(|| probe.calls.lock().expect("calls").len() == 3).await;
                release.send(()).expect("release");
                stop.send(true).expect("stop");
            };
            let (ran, ()) = tokio::join!(r.watch.coordinate(&r.probe, &r.mail, rx), driver);
            ran.expect("coordinate");
            assert_eq!(r.sends(), [0]);
            let times: Vec<u64> = r.probes().iter().map(|(t, _)| *t).collect();
            assert_eq!(times, [0, 31, 61]);
        }
    }
}
