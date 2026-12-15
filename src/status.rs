//! `kvakk --status`, deploy's `status_command`: run with bash as the app
//! user in `current/`, killed after 5 s, its output shown under the
//! project's `service:` line in `deploy status`. deploy already prints
//! whether the service runs, so this prints what only kvakk can tell: the
//! config on disk (which may differ from what a running kvakk loaded) and
//! whether the writer lock is held at this instant. No secret is printed.
//!
//! `kvakk --status --watcher` reports the watcher instead, from its own
//! directory ([`crate::watcher::dir`]) wherever it is run: the lock, and the
//! incident and mails its state file holds, as of their last write. It
//! probes nothing over the network and prints no value from the config.
//!
//! Each form reports only its own role: a config of the other role at the
//! root is a failure, as it is for the daemon.

use std::process::ExitCode;

use crate::{
    Role, config,
    data::{self, Root},
    time,
    watcher::state::{Fault, State},
};

/// Its stdout is the report deploy shows, not a log.
#[allow(clippy::print_stdout)]
pub(crate) fn print(role: Role) -> ExitCode {
    let root = match role.root() {
        Ok(root) => root,
        Err(e) => {
            println!("{}: {e}", role.name());
            return ExitCode::FAILURE;
        }
    };
    let ok = report(role, &root);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[allow(clippy::print_stdout)]
fn report(role: Role, root: &Root) -> bool {
    let mut ok = true;
    let name = role.name();
    match config::Mode::load(&root.config()) {
        Ok(config::Mode::Receiver(c)) if role == Role::Receiver => {
            println!(
                "config (on disk): receiver with {} configured hosts",
                c.hosts().len()
            );
        }
        Ok(config::Mode::Watcher(_)) if role == Role::Watcher => {
            println!("config (on disk): a watcher");
        }
        Ok(_) => {
            // The other role's lock and state are not this report's.
            println!("config (on disk): {}", role.mismatch(root));
            return false;
        }
        Err(e) => {
            ok = false;
            println!("config (on disk): {e}");
        }
    }
    let lock = match data::probe(root) {
        data::Probe::Held => format!("held ({name} is running)"),
        data::Probe::Free => format!("not held ({name} is not running)"),
        data::Probe::Missing => {
            format!(
                "no lock file at {} ({name} never started)",
                root.file(data::DataFile::Lock).display()
            )
        }
        data::Probe::MissingDirectory => {
            ok = false;
            format!(
                "{} is missing; create it before starting the {name}",
                root.data().display()
            )
        }
        data::Probe::Error(e) => {
            ok = false;
            format!("cannot probe: {e}")
        }
    };
    println!("writer lock: {lock}");
    if role == Role::Watcher {
        match State::load(root) {
            Ok(s) => {
                match &s.incident {
                    Some(i) => println!(
                        "incident: open since {} ({} things seen{})",
                        time::show(i.first),
                        i.seen.len(),
                        if i.more { " or more" } else { "" }
                    ),
                    None => println!("incident: none open"),
                }
                println!(
                    "mails owed: {}, dropped unreported: {}",
                    s.owed(),
                    s.dropped()
                );
                println!(
                    "mail path: {}",
                    match s.fault() {
                        None => "no failure known",
                        Some(Fault::Check) => "failing: the last login check failed",
                        Some(Fault::Send) => "failing: the last send failed",
                    }
                );
            }
            Err(e) => {
                ok = false;
                println!("watcher state: {e}");
            }
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_fails_a_root_without_config_or_data() {
        let dir = crate::journal::tests::dir("status-empty");
        let root = Root::at(&dir).expect("root");
        assert!(!report(Role::Receiver, &root));
        assert!(!report(Role::Watcher, &root));
    }
}
