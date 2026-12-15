# kvakk todo

The receiver as `reference/requirements.md` specifies it, cut into items. Points
cited as "R1" and so on are that document's numbered receiver requirements.

Standing rulings from the owner (2026-12-14):

- No axum. HTTP is served without a web framework.
- No dependency that compiles C or assembly into kvakk: no aws-lc-rs or
  aws-lc-sys, no ring, no vendored OpenSSL. Where kvakk itself picks the TLS
  stack, it is rustls with `rustls-graviola` as the crypto provider. The
  receiver host has every CPU feature graviola needs.
  native-tls, as bifrost-smtp uses for mail, is fine: it links the system's
  OpenSSL and builds no C, so the hosts building kvakk need OpenSSL's
  development headers.
- kvakk is MIT. If code from `research/ntfy-rs` is ever taken, kvakk takes
  that project's licenses (Apache-2.0 OR GPL-2.0-only) instead.
- `research/` (gitignored) holds reference clones to read, never to edit:
  `deploy` (how kvakk is deployed to the receiver host), `whistle` (a log
  archiver), `cowbell` (how the dev hosts, the watcher host among them,
  are kept in step), `bz` and `brokkr` (tools cowbell installs everywhere
  that run as a service on one host only), `bifrost` (the owner's email
  library, which the watcher sends mail with) and `ntfy-rs` (the ntfy wire
  format). A change kvakk needs in deploy, whistle, cowbell, bz, brokkr or
  bifrost is filed in that project's bz (`bz new -p <project>`),
  never made here. `cowbell.toml` is the owner's to edit by hand.
