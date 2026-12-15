# Before 1.0.0

Work items that must be resolved before the first public release (crates.io
and the public GitHub repository). Each item is self-contained: hand it to an
agent with "resolve this". Remove an item when it is done.

Background: the repository is public, and kvakk is meant to be usable by any
operator on any tailnet, not only the owner's. Nothing site-specific may be
compiled in, and nothing durable may name the owner's fleet. kvakk is also
deployed, so stored codes (kinds, problems, findings, tags) are appended,
never renumbered or dropped, and old records must still decode.

## Blockers

### 1. bifrost-smtp is a git dependency

The owner's item, not an agent's: they are publishing bifrost-smtp.
crates.io rejects packages with git dependencies. When bifrost-smtp is on
crates.io, switch `Cargo.toml` to the published
version, check the API still matches `src/watcher/mail.rs`, and update the
comment beside it (it says the dependency is pinned to a revision).

### 8. Owner decision on Git history

The owner's decision: leave the history as it is or rewrite it. The
history already published on GitHub names the owner's deployment (domains,
hosts, companies, accounts, people, paths); the inventory is in the
owner's operations project. No live secret was found in it. Commits not
yet pushed carry the same kind of detail in notes since removed from the
tree.

## Release hygiene

### 11. Published bifrost-smtp Rust floor

When switching to the crates.io release, check its declared `rust-version`
against kvakk's 1.97 floor, verified with the current pinned revision.
Update the manifest field if the release requires newer Rust, and update
its comment to match the published dependency.
