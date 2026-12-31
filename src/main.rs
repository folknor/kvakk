//! kvakk: receives security alerts from the servers and gets them to the
//! owner. What it must do is reference/requirements.md; the wire contract
//! with its senders is reference/protocol.md.
//!
//! It runs as a `rust` project under deploy on the receiver host, in `current/`:
//! `./config.toml` is its config ([`config`]), `./data` its runtime data
//! ([`data`]) and its append-only store ([`journal`]), `$PORT` its loopback
//! port behind Caddy ([`server`], whose every request [`ingest`] answers;
//! the owner's phone subscribes there to what [`publish`] renders, through
//! [`subscribe`]), and
//! `~/.restart-requested` or SIGTERM its cue to exit ([`shutdown`]).
//! `kvakk --status` is deploy's `status_command` ([`status`]), and
//! `kvakk --history` prints every publication the store renders, beyond
//! what the phone's replay keeps ([`history`]), and `kvakk --hosts` the
//! hosts and nodes the store watches and has bound ([`hosts`]),
//! `kvakk --check` whether those let it start with a config ([`check`]), and
//! `kvakk --verdicts` how the claimed alerts were resolved
//! ([`claims::verdicts`]).
//!
//! The same binary is the watcher on another host (requirements R9) as `kvakk
//! --watcher`, rooted in [`watcher::dir`] rather than the working directory
//! ([`watcher`]); `kvakk deploy` restarts that watcher after the installer
//! installs a new build ([`deploy`]). `kvakk note` posts a
//! note to the receiver from another machine ([`send`]), and `kvakk open`,
//! `claim` and the others share out the open alerts there ([`commands`]).
//! The command line names the role and
//! with it the root ([`data::Root`]); a config of the other role there is
//! refused before anything is locked or opened.

// Abstract notification sockets, flock-style locks and Unix signals are
// Linux facilities; elsewhere kvakk would build and then fail at runtime.
#[cfg(not(target_os = "linux"))]
compile_error!("kvakk runs only on Linux");

mod asr;
mod auth;
mod body;
mod check;
mod claims;
mod client;
mod commands;
mod config;
mod conn;
mod content;
mod contract;
mod data;
mod deadman;
mod dedup;
mod defect;
mod deploy;
mod digest;
mod entropy;
mod exchange;
mod firewall;
mod history;
mod hosts;
mod identity;
mod ingest;
mod journal;
mod json;
mod lag;
mod ledger;
mod linux;
mod log;
mod logins;
mod note;
mod numbers;
mod publish;
mod record;
mod roster;
mod rules;
mod send;
mod server;
mod settings;
mod shutdown;
mod site;
mod sqlstop;
mod status;
mod storage;
mod subscribe;
mod sysmon;
mod tailnet;
mod text;
mod time;
mod timing;
mod unlocks;
mod watcher;
mod wire;

use std::{path::PathBuf, process::ExitCode, sync::Arc};

/// Maximum number of commands waiting for the store thread. Only `Post`
/// commands carry a body permit; ingress's body semaphore bounds those bytes.
const WRITER_QUEUE: usize = 64;

/// How often an idle store thread checks the dead-man's deadlines.
const TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// At most one failed tailnet lookup line per this interval.
const TAILNET_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The daemon's fatal error goes to its log; `kvakk deploy` and usage are
/// command-line output, read by a person or by an install hook.
fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    else {
        return cli_error("kvakk: arguments must be valid UTF-8", ExitCode::from(2));
    };
    match args.as_slice() {
        [] => daemon(Role::Receiver),
        [a] if a == "--watcher" => daemon(Role::Watcher),
        [a] if a == "--status" => status::print(Role::Receiver),
        [a, b] if a == "--status" && b == "--watcher" => status::print(Role::Watcher),
        [a] if a == "--hosts" => match hosts::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => cli_error(&format!("kvakk --hosts: {e}"), ExitCode::FAILURE),
        },
        [a, rest @ ..] if a == "--check" && rest.len() <= 1 => {
            match check::run(rest.first().map(String::as_str)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => cli_error(&format!("kvakk --check: {e}"), ExitCode::FAILURE),
            }
        }
        [a] if a == "deploy" => match deploy::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => cli_error(&format!("kvakk deploy: {e}"), ExitCode::FAILURE),
        },
        [a] if a == "--help" || a == "-h" || a == "help" => match commands::print(HELP) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => cli_error(&format!("kvakk: {e}"), ExitCode::FAILURE),
        },
        [a, rest @ ..] if a == "note" => send::run(rest),
        [a, rest @ ..] if commands::is(a) => commands::run(a, rest),
        [a, rest @ ..] if a == "--verdicts" => claims::verdicts::run(rest),
        [a, rest @ ..] if a == "--history" && rest.len() <= 1 => {
            match history::since(rest.first().map(String::as_str)) {
                Some(since) => match history::run(since) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => cli_error(&format!("kvakk --history: {e}"), ExitCode::FAILURE),
                },
                None => cli_error(
                    "kvakk --history: SINCE is Unix seconds, signed",
                    ExitCode::from(2),
                ),
            }
        }
        _ => cli_error(
            &format!("kvakk: this is no command, or not how it is used.\n\n{HELP}"),
            ExitCode::from(2),
        ),
    }
}

fn daemon(role: Role) -> ExitCode {
    match run(role) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("kvakk", "{e}");
            ExitCode::FAILURE
        }
    }
}

/// Which daemon a command line asks for, and so where its root is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Rooted in the working directory: deploy's `current/`.
    Receiver,
    /// Rooted in [`watcher::dir`] under `HOME`.
    Watcher,
}

impl Role {
    const fn name(self) -> &'static str {
        match self {
            Self::Receiver => "receiver",
            Self::Watcher => "watcher",
        }
    }

    /// Resolves this role's root, once per invocation.
    fn root(self) -> Result<data::Root, String> {
        match self {
            Self::Receiver => data::Root::current(),
            Self::Watcher => data::Root::at(&watcher::dir(&shutdown::home()?)),
        }
    }

    /// The refusal for a config of the other role at `root`.
    fn mismatch(self, root: &data::Root) -> String {
        match self {
            Self::Receiver => format!(
                "{} is a watcher config; run the watcher as kvakk --watcher",
                root.config().display()
            ),
            Self::Watcher => format!(
                "{} is a receiver config; the watcher's directory holds a watcher config",
                root.config().display()
            ),
        }
    }
}

/// A command-line mode's error, as plain stderr text: not a log record.
fn cli_error(text: &str, code: ExitCode) -> ExitCode {
    log::tell(text);
    code
}

/// What `kvakk --help` prints.
const HELP: &str = "\
kvakk gets security alerts from servers to their owner's phone.

On a machine that may share out the alerts:
  kvakk open      lists the open alerts, or shows some in full
  kvakk claim     takes alerts on, so that nobody else does
  kvakk claims    lists the claims made here
  kvakk renew     keeps a claim for longer, and tells how it stands
  kvakk release   lets go of a claim, for others to take
  kvakk resolve   says what became of alerts and takes them off the list
  kvakk retry     sends again what got no answer
  kvakk history   prints earlier messages, the digest and notes too
  kvakk verdicts  prints how alerts were resolved
On a machine that may write to the owner's phone:
  kvakk note      sends a message there
Each of these explains itself: kvakk open --help

On the receiver, in its directory:
  kvakk                                 runs the receiver
  kvakk --status                        its config, and whether it runs
  kvakk --history [SINCE]               every message so far, the digest too
  kvakk --hosts                         the hosts it watches
  kvakk --check [CONFIG]                whether a config fits its store
  kvakk --verdicts [SINCE] [--json]     how alerts were resolved
On the watcher's host:
  kvakk --watcher                       runs the watcher
  kvakk --status --watcher              its config, and whether it runs
  kvakk deploy                          restarts it after an install
";

/// Wakes the store thread so the dead-man's deadlines are checked while no
/// post arrives. A tick already queued is enough, so a busy writer never
/// sees them pile up; every command checks the deadlines anyway.
async fn tick(tx: tokio::sync::mpsc::Sender<ledger::Command>) {
    let mut every = tokio::time::interval(TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) =
            tx.try_send(ledger::Command::Tick)
        {
            return;
        }
    }
}

/// Runs the role the command line named (the watcher is R9), refusing a
/// config of the other role at its root.
fn run(role: Role) -> Result<(), String> {
    let root = role.root()?;
    match (role, config::Mode::load(&root.config())?) {
        (Role::Receiver, config::Mode::Receiver(config)) => receive(&root, &config),
        (Role::Watcher, config::Mode::Watcher(config)) => watcher::run(root, &config),
        _ => Err(role.mismatch(&root)),
    }
}

/// Resolves the receiver's deploy inputs once, at startup.
fn receiver_settings() -> Result<(PathBuf, u16), String> {
    let home = shutdown::home()?;
    let text = std::env::var("PORT").map_err(|_| "PORT is not set".to_owned())?;
    let port = match text.parse::<u16>() {
        Ok(port) if port != 0 => port,
        _ => return Err("PORT is not a port number from 1 to 65535".to_owned()),
    };
    Ok((home.join(shutdown::FLAG), port))
}

/// Opens the store and replays it: the index, and what replay publishes
/// again, the publications of the frames within retention, rendered as
/// they replay (ids follow once the identity is known), at most as many as
/// the log holds.
fn replay(
    root: &data::Root,
    hosts: &std::collections::HashMap<String, ledger::HostView>,
    judging: (timing::Timing, storage::Storage),
    retention: publish::Retention,
) -> Result<(journal::Journal, ledger::Index, publish::Replayed), String> {
    let (timing, storage) = judging;
    let began = std::time::Instant::now();
    let mut index = ledger::Index::new(timing, storage);
    let mut frames = 0u64;
    let name = |key: &str| {
        hosts
            .get(key)
            .map_or(key, |host| host.name.as_str())
            .to_owned()
    };
    let mut retained = publish::Replay::new(retention);
    let store_path = root.file(data::DataFile::Store);
    let journal = journal::Journal::open(&store_path, |f| {
        index.apply(&f)?;
        frames += 1;
        retained.frame(&f, &name);
        Ok(())
    })?;
    log::info!(
        "store",
        "{frames} records replayed from {}, {} bytes, in {} ms; memory {}",
        store_path.display(),
        journal.end(),
        began.elapsed().as_millis(),
        memory()
    );
    Ok((journal, index, retained.finish()))
}

/// What the process has in memory now, and had at most so far, as the kernel
/// counts it. Logged after replay, which makes most of it: the store is read
/// whole and its index kept in memory, and `reference/performance.md` says
/// from what size on that is to be looked at again.
fn memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map_or("unknown", str::trim)
    };
    format!("{}, at most {}", field("VmRSS:"), field("VmHWM:"))
}

/// Runs the writer on its own thread. `gone` is signalled once its command
/// loop has returned and its receiver is dropped, before the writer itself
/// is freed.
fn spawn_store(
    writer: ledger::Writer,
    rx: tokio::sync::mpsc::Receiver<ledger::Command>,
    gone: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), String> {
    std::thread::Builder::new()
        .name("store".to_owned())
        .spawn(move || {
            // Request tasks, the ticker, and startup hold senders while
            // serving. A panic loses the sole writer and can leave a
            // stored frame unpublished.
            // The writer is owned out here, so neither path waits on its
            // drop: a store of years holds an index of gigabytes, whose
            // freeing outlasts server::STOP_WAIT.
            let mut writer = writer;
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writer.run(rx))).is_err() {
                // The unit deploy writes has Restart=always, so
                // systemd starts kvakk again.
                log::error!(
                    "store",
                    "store thread panicked; exiting for journal recovery"
                );
                std::process::exit(1);
            }
            // The receiver is dropped, so the sole writer can commit
            // nothing more: the store's work is over, and shutdown waits
            // only for this. Every commit was synced before its answer, so
            // freeing the writer afterwards owes the store nothing, and an
            // exit may cut it short. A send error means nobody waits any
            // more.
            if let Some(gone) = gone {
                gone.send(()).ok();
            }
            drop(writer);
        })
        .map(drop)
        .map_err(|e| format!("cannot start the store thread: {e}"))
}

/// Starts the watch and returns the journal cursor after replay.
async fn start_watch(tx: &tokio::sync::mpsc::Sender<ledger::Command>) -> Result<u64, String> {
    let (done, started) = tokio::sync::oneshot::channel();
    tx.send(ledger::Command::Start { done })
        .await
        .map_err(|_| "the store thread is gone".to_owned())?;
    started
        .await
        .map_err(|_| "the store thread is gone".to_owned())?
}

/// The tailnet listener's two halves, sharing one health, if the config
/// has a `[tailnet]` table: what ingest's step 1 asks, and what the server
/// binds.
fn tailnet_parts(config: &config::Config) -> Option<(ingest::Tailnet, server::TailnetListener)> {
    let t = config.tailnet()?;
    let health = Arc::new(tailnet::Health::new());
    let pins = config
        .hosts()
        .iter()
        .filter_map(|h| {
            h.node()
                .map(|node| (node.to_owned(), (h.key().as_str().to_owned(), h.class())))
        })
        .collect();
    Some((
        ingest::Tailnet {
            config: t.clone(),
            pins,
            machines: config
                .machines()
                .iter()
                .map(|a| (a.node.clone(), a.clone()))
                .collect(),
            health: Arc::clone(&health),
            failing: log::Throttle::new(TAILNET_LOG_EVERY),
        },
        server::TailnetListener {
            listen: t.listen,
            health,
        },
    ))
}

/// The writer told which nodes `[tailnet] forget` lists and which a
/// `[[machine]]` pins.
fn writer_nodes(writer: ledger::Writer, config: &config::Config) -> ledger::Writer {
    let forget = config.tailnet().map(|t| t.forget.clone());
    writer
        .forgetting(forget.unwrap_or_default())
        .with_machines(config.machines().iter().map(|a| a.node.clone()).collect())
}

/// Starts the claims ([`claims`]) if a machine may use them. What they need
/// of the store is taken before its writer decides anything new. A failure
/// is theirs alone.
fn start_claims(setup: claims::Setup) -> Option<claims::Handle> {
    claims::spawn(setup)
        .inspect_err(|e| log::error!("claims", "{e}; no claims until restart"))
        .ok()
}

/// Whether the config lets any machine use the claims.
fn claiming(config: &config::Config) -> bool {
    config.machines().iter().any(|a| a.claims)
}

/// What the claims start with, if the config lets a machine use them.
fn claims_setup(
    root: &data::Root,
    config: &config::Config,
    journal: &journal::Journal,
) -> Option<claims::Setup> {
    claiming(config).then(|| claims::Setup {
        journal: root.file(data::DataFile::Claims),
        store: root.file(data::DataFile::Store),
        synced: journal.synced(),
        from: journal.next_seq(),
        names: config
            .hosts()
            .iter()
            .map(|h| (h.key().as_str().to_owned(), h.name().to_owned()))
            .collect(),
    })
}

/// Starts the receiver and serves until told to stop.
fn receive(root: &data::Root, config: &config::Config) -> Result<(), String> {
    let (flag, port) = receiver_settings()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    let stop = {
        let _entered = runtime.enter();
        shutdown::watch_restart(flag).map_err(|e| format!("cannot watch signals: {e}"))?
    };
    if *stop.borrow() {
        return Ok(());
    }
    let _lock = data::lock(root)?;
    if *stop.borrow() {
        return Ok(());
    }
    let hosts = host_views(config);
    let (journal, index, retained) = replay(
        root,
        &hosts,
        (config.timing(), config.storage()),
        config.retention(),
    )?;
    if *stop.borrow() {
        return Ok(());
    }
    let health = Arc::new(ledger::StoreHealth::default());
    let outbox = Arc::new(publish::Outbox::new(config.retention()));
    let unauthorized = Arc::new(auth::Unauthorized::default());
    let (tx, rx) = tokio::sync::mpsc::channel(WRITER_QUEUE);
    let links = ledger::Links {
        health: Arc::clone(&health),
        outbox: Arc::clone(&outbox),
        unauthorized: Arc::clone(&unauthorized),
    };
    let mut claims_setup = claims_setup(root, config, &journal);
    let writer = ledger::Writer::new(journal, index, links, hosts, retained);
    let (gone_tx, gone) = tokio::sync::oneshot::channel::<()>();
    let mut gone_tx = Some(gone_tx);
    let mut spawned = false;
    let serving = runtime.block_on(async {
        let listeners = server::bind(port).await?;
        if *stop.borrow() {
            return Ok(true);
        }
        let gone_tx = gone_tx.take();
        spawn_store(writer_nodes(writer, config), rx, gone_tx)?;
        spawned = true;
        // The watched hosts are stored only once kvakk is sure to serve, and
        // before it does, so no post is decided against the old set. Once
        // Start is queued, wait for the writer even if shutdown is requested.
        let after_replay = start_watch(&tx).await?;
        tokio::spawn(publish::log(Arc::clone(&outbox), after_replay));
        if *stop.borrow() {
            return Ok(true);
        }
        // After the start above, which stores the identity they read. The
        // thread ends with ingest, its last handle. No exit below waits for
        // it: whatever was answered was synced, whoever got no answer
        // asks again, and the next start cuts an entry half written.
        let claims = claims_setup.take().and_then(start_claims);
        let (tailnet, tailnet_listener) = tailnet_parts(config).unzip();
        let ingest = Arc::new(ingest::Ingest::new(
            auth::Auth::new(config),
            ingest::Shared {
                unauthorized: Arc::clone(&unauthorized),
                writer: tx.clone(),
                health,
                outbox,
                stop: stop.clone(),
                rules: config.rules().clone(),
                tailnet,
                claims,
            },
        ));
        tokio::spawn(tick(tx.clone()));
        server::serve(
            listeners,
            config.hosts().len(),
            ingest,
            &unauthorized,
            stop,
            tailnet_listener,
        )
        .await
    });
    let stopped = stop_writer(runtime, &tx, spawned.then_some(gone));
    let clean = match serving {
        Ok(clean) => clean,
        Err(error) if stopped && !claiming(config) => return Err(error),
        Err(error) => {
            // `_lock` is still held: returning would release it while the
            // writer, or the claims' own, may yet append.
            log::error!("kvakk", "{error}");
            std::process::exit(1)
        }
    };
    if !clean {
        log::warning!(
            "shutdown",
            "stopped with connections or refusals still pending after the drain deadline"
        );
        std::process::exit(1)
    }
    if !stopped {
        std::process::exit(1)
    }
    log::info!("shutdown", "stopped");
    std::process::exit(0)
}

/// Every exit after serving starts goes through here. The writer stop and
/// runtime teardown share one [`server::STOP_WAIT`] window, subject to
/// synchronous stderr writes (see [`log`]). A drain that came back clean says only
/// that the HTTP connections finished, and with them every refusal ingress
/// was having recorded ([`server::serve`]): a request that met its answer
/// deadline can leave a post queued, and a live one after an unclean drain
/// can still be queueing. So a stop is queued behind what is already
/// accepted, and the store thread's `gone`, sent once the writer and its
/// receiver are dropped, is awaited until the deadline. What the window
/// leaves goes to runtime teardown; tokio does not wait past it. Nothing
/// is joined: once `gone` fires the store has no work left.
///
/// False when the writer was not confirmed gone in time. Its commits may
/// still be running, so the caller must exit while holding the data lock.
/// A post cut off here was never answered as stored; a frame cut mid-write
/// is truncated by journal replay.
fn stop_writer(
    runtime: tokio::runtime::Runtime,
    tx: &tokio::sync::mpsc::Sender<ledger::Command>,
    gone: Option<tokio::sync::oneshot::Receiver<()>>,
) -> bool {
    let deadline = std::time::Instant::now() + server::STOP_WAIT;
    let stopped = gone.is_none_or(|gone| {
        runtime.block_on(async {
            let wait = async {
                let (done, _acked) = tokio::sync::oneshot::channel();
                // A closed queue means the writer is already returning;
                // `gone` still decides.
                drop(tx.send(ledger::Command::Stop { done }).await);
                gone.await.is_ok()
            };
            tokio::time::timeout_at(deadline.into(), wait)
                .await
                .unwrap_or(false)
        })
    });
    if !stopped {
        log::warning!(
            "shutdown",
            "the store thread was not confirmed stopped in time"
        );
    }
    runtime.shutdown_timeout(deadline.saturating_duration_since(std::time::Instant::now()));
    stopped
}

/// The ledger's view of each configured host, by key.
fn host_views(config: &config::Config) -> std::collections::HashMap<String, ledger::HostView> {
    config
        .hosts()
        .iter()
        .map(|host| {
            let view = ledger::HostView {
                name: host.name().to_owned(),
                defender: host.defender(),
                class: host.class(),
                node: host.node().map(str::to_owned),
            };
            (host.key().as_str().to_owned(), view)
        })
        .collect()
}
