# Receiver operations scripts

## Config edits

`scripts/make-config.py` reserves the name `ntfy` for the subscriber's
token file. It checks the roster for valid host labels and collisions,
including differences in ASCII case, before creating any output. This
reservation belongs to the generator alone.

`scripts/rename-host.py`, `scripts/set-staff.py` and
`scripts/set-site-rules.py` require Python 3.11 or later, with nothing beyond
its standard library, and a matching receiver binary named `kvakk` on PATH.
Run `python3 -B scripts/test_ops.py` with the same prerequisites.
`brokkr check` runs this suite with the receiver it builds. Its
`python3` needs Python 3.11 or later.

The editors take an exclusive advisory lock on the config's directory
before reading. It remains held across replacement, so concurrent editors
read the preceding edit. Other writers must cooperate for this to hold.
Only a host can match, by the ASCII case-insensitive key in
`protocol.md` "Authentication". Machine and legacy agent names are separate.
A known process matching all four decoded fields (parent name ignores ASCII
case, user, image and command line match exactly) is left alone, and a
value that is already set leaves the file as it is.

An edit replaces, removes or adds one statement or table in the text and
leaves everything else as it was, comments and line endings included.
`tomllib` alone reads TOML, also to tell where a statement ends, so any
spelling of a key or a header is recognised. A replaced value keeps the
comment behind it. Comments inside a `staff` list go when it is replaced, and
the one behind it too when it is removed. Hosts must be `[[host]]` tables, and
known processes `[[host.known_process]]` tables for one to be added: with an
inline array, an empty one included, the script refuses and leaves the file
alone.

A new known process goes behind the host's last one, or else behind the last
table of that host. Comments that follow there can hold settings that are
commented out. The new table goes behind them, but before the first header that is
commented out, so that a setting still belongs to its table when it is
uncommented. If no `=` stands in those comments, the ones right above a
header, set off by a blank line, are taken as its heading and stay with it. This is a
convention: a comment does not say whether it is a disabled header or, say,
a line of a disabled string.

The editor compares the parsed result with the expected change to that
host. It runs `kvakk --status` against the candidate and an empty data
directory in a private directory beside the config. Only a successful
check allows replacement, with the original mode restored explicitly.

A new name can belong to a tailnet node, which only the store tells. So
`rename-host.py`, before it replaces the config, also runs `kvakk --check` on the
candidate (`delivery.md`, "Checking a config against the store") in the
directory the config is in, links resolved, if `data` stands there too, as it
does for a receiver under deploy. It shows what the check says and leaves the
config alone if it fails, also for a store it cannot read; run it as kvakk's
user. A pin that takes a name from another node is allowed. The script
prints the check's warning before replacing the config. If the replacement
was unintended, correct the config before restarting kvakk.

Where there is no `data`, as on a workstation, it renames the host and says
that the name was not checked. Then ask the receiver before the config goes
there, in its directory:

```sh
ssh kvakk@receiver 'cd current && ./.deploy-bin/kvakk --check /dev/stdin' < config.toml
```

The other two editors change no name and no pin, and do not ask.

## Store inspection

`scripts/store-posts.py` and `scripts/show-event.py` scan for JSON objects
with `host` and `sent`. Incidental JSON can match. Neither tool checks
journal frames or establishes that a post was committed. Offsets count
bytes from the beginning of the file to the opening brace, including all
binary framing. The record filter tests the integer `record` of each
event in the decoded envelope's `events` array.
