# Changelog

All notable changes to kvakk are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and kvakk uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-15

First release, after the first live run with senders on every Windows
server.

### Added

- Receiver: an authenticated HTTP ingest where each sender token is bound
  to one host name, and a post for another host or from an unknown host is
  itself an alert.
- An append-only store, committed before anything acts on a post.
- Classification and severity rules for Defender detections and state,
  disabled protection, cleared logs, logons, Sysmon and firewall events.
- Deduplication, a dead-man switch for servers that go silent, and a daily
  digest.
- Delivery to the owner's phone through ntfy, behind a read-only
  subscriber token.
- `--status` for deploy, and a `deploy` subcommand.
- Watcher: probes the receiver from another host and mails the owner when
  the receiver itself goes quiet.

[1.0.0]: https://github.com/folknor/kvakk/releases/tag/v1.0.0
