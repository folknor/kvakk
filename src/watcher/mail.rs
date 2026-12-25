//! Mail to the owner through bifrost-smtp: SMTP over implicit TLS
//! (straumr-tls) to the configured relay, using the watcher's SMTP login
//! (`reference/requirements.md`, Decisions and point 10).
//!
//! Each send and each login check ([`Mailer::check`]) opens its own
//! connection. A send runs on a blocking thread under one overall deadline besides the
//! per-operation timeout. Its result is definite only when it succeeds; a
//! failure may still have been accepted (the reply lost after the final
//! dot), and a retry uses the same `Message-ID`, date and text, so the
//! owner can recognise a duplicate. Failed mails are retried while queued,
//! even after a permanent reply: SMTP gives no reliable way to tell a
//! rejection of this one message from a rejection of the account (a wrong
//! password is a 5xx too). The error is reported in kvakk's words, never
//! with the server's name or text.

use std::time::{Duration, Instant, UNIX_EPOCH};

use bifrost_smtp::{
    Message, SmtpTransport, Transport,
    error::Error as MessageError,
    message::{Mailbox, header::ContentType},
};

use super::{state, tuning::Tuning};
use crate::{config, time};

/// Last Unix second in year 9999, the largest year RFC 5322 can express.
const RFC5322_LAST_SECOND: u64 = 253_402_300_799;

pub(crate) struct Mailer {
    server: String,
    user: String,
    password: String,
    from: Mailbox,
    to: Mailbox,
    tuning: Tuning,
}

impl Mailer {
    /// Fails, and with it the start, only on a server name that TLS cannot
    /// be set up for: a configuration error no retry fixes.
    pub(super) fn new(config: &config::Mail, tuning: Tuning) -> Result<Self, String> {
        config::check_server(config.server())?;
        let mailer = Self {
            server: config.server().to_owned(),
            user: config.user().to_owned(),
            password: config.password().to_owned(),
            from: config.from().clone(),
            to: config.to().clone(),
            tuning,
        };
        mailer.transport()?;
        Ok(mailer)
    }

    /// A transport of its own for each operation. Mail is rare, so a pool
    /// saves nothing, and a fresh connection makes every success prove the
    /// login as it stands now: a reused session would keep working after
    /// the app password was revoked, and so would a check made on one.
    fn transport(&self) -> Result<SmtpTransport, String> {
        Ok(SmtpTransport::relay(&self.server)
            .map_err(|_| "mail: cannot set up TLS for the server".to_owned())?
            .password(self.user.clone(), self.password.clone())
            .timeout(Some(self.tuning.smtp_operation_bound))
            .build())
    }

    /// Runs `op` on a fresh transport under the overall deadline, then
    /// closes the transport's connection.
    fn with_transport<T>(
        &self,
        op: impl FnOnce(&SmtpTransport) -> Result<T, String>,
    ) -> Result<T, String> {
        let transport = self.transport()?;
        let deadline = Instant::now() + self.tuning.smtp_deadline;
        let result = transport.with_send_deadline(Some(deadline), op);
        transport.shutdown();
        result
    }

    /// Connects, logs in and sends NOOP, without mailing anyone: proves the
    /// server, the TLS and the app password, not the recipient, which only
    /// a real send (or a bounce) can.
    pub(crate) fn check(&self) -> Result<(), String> {
        self.with_transport(|t| match t.test_connection() {
            Ok(true) => Ok(()),
            Ok(false) => Err("the mail server did not answer NOOP".to_owned()),
            Err(e) => Err(describe(&e)),
        })
    }

    /// Sends the prepared mail with its frozen drop report.
    pub(crate) fn send(&self, mail: &state::Mail) -> Result<(), String> {
        let dropped = mail
            .reported_drops
            .ok_or_else(|| "the mail was not prepared for sending".to_owned())?;
        let mut body = mail.body.clone();
        if dropped > 0 {
            body.push_str(&format!(
                "\n(Watcher mails dropped because the outbox was full: {dropped}.)\n"
            ));
        }
        // The Date header has whole-second precision. Keep the stored time
        // untouched, but cap its header value: a bad watcher clock must not
        // make Bifrost reject this mail forever and block the ordered outbox.
        let seconds = u64::try_from(time::unix_seconds(mail.created))
            .unwrap_or(0)
            .min(RFC5322_LAST_SECOND);
        let date = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| "the mail date is out of range".to_owned())?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(self.to.clone())
            .subject(mail.subject.clone())
            .message_id(Some(mail.id.clone()))
            .date(date)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|e| format!("the mail could not be built: {}", build_cause(&e)))?;
        self.with_transport(|t| t.send(&message).map(|_| ()).map_err(|e| describe(&e)))
    }
}

fn describe(e: &bifrost_smtp::transport::smtp::Error) -> String {
    if let Some(code) = e.status() {
        match e.enhanced_status_code() {
            Some(enhanced) => format!("the mail server answered {code} ({enhanced})"),
            None => format!("the mail server answered {code}"),
        }
    } else if e.is_timeout() {
        "the mail server timed out".to_owned()
    } else if e.is_tls() {
        "TLS with the mail server failed".to_owned()
    } else if e.is_network() || e.is_connection() {
        "the mail server could not be reached".to_owned()
    } else {
        "the mail could not be sent".to_owned()
    }
}

/// A useful local build cause without echoing arbitrary header or body text.
fn build_cause(error: &MessageError) -> String {
    match error {
        MessageError::MissingFrom => "the sender is missing".to_owned(),
        MessageError::MissingTo => "the recipient is missing".to_owned(),
        MessageError::TooManyFrom => "there are multiple sender addresses".to_owned(),
        MessageError::EmailMissingAt => "an address is missing @".to_owned(),
        MessageError::EmailMissingLocalPart => "an address has no local part".to_owned(),
        MessageError::EmailMissingDomain => "an address has no domain".to_owned(),
        MessageError::CannotParseFilename => "an attachment filename is invalid".to_owned(),
        MessageError::Io(error) => format!("an I/O error ({:?})", error.kind()),
        MessageError::NonAsciiChars => "a header contains non-ASCII data".to_owned(),
        MessageError::InvalidInput(reason)
            if reason.contains("Date year outside the RFC 5322 range") =>
        {
            "the Date year is outside the RFC 5322 range".to_owned()
        }
        MessageError::InvalidInput(_) => "the message contains invalid input".to_owned(),
        _ => "an unclassified message build error".to_owned(),
    }
}

/// A new mail from `draft`, made at `created` with a fresh hex identifier.
pub(crate) fn mail(draft: super::judge::Draft, created: time::Ticks, id: &str) -> state::Mail {
    state::Mail {
        // RFC 5322 allows one atom on the right of the Message-ID. The
        // random hex makes each ID unique without requiring a DNS domain.
        id: format!("<{id}@kvakk-watcher>"),
        created,
        subject: draft.subject,
        body: draft.body,
        reported_drops: None,
    }
}
