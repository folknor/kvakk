# Performance

The durable record of measured numbers. Each section says what was
measured, on what, with what build, so a later run can be compared with it.

## Store size, startup and memory

The receiver replays its whole store before it binds its listeners
(`replay` in `src/main.rs`), and deploy needs a listener within 30 seconds.
Replay rebuilds the index (`Index` in `src/ledger.rs`). For exact retries
and duplicate detection it keeps every stored post's answer, every
accepted (host, path, `id`) and every stored event identity. These grow
with the store and have no age or count limit.

Memory also depends on what the hosts report. For each host the index
keeps every distinct combination of IPBan rule ID and property hash,
a flag for each firewall rule ID recording whether all its adds and
changes were package adds, and the latest failure time for each channel
reported unreadable. It also keeps the time of every new Defender
platform update, however many there are, until a record of any host is
stored more than 10 minutes from the update's arrival, either way. When a watch gives a host name to another node,
kvakk drops these indexes for that host, including its retry and event
history. The records stay on disk.

For each machine the index keeps every stored note's `id` and body
digest for retries. Only the list of arrival times used to check the
note budget stops at the latest 100 notes per machine.

### Method

`scripts/store-bench.py generate` drives the real writer through a
simulated clock (the `generate_store` test, `src/ledger/generate.rs`), so
every frame is decided, checked and appended by the one commit path, and
the store ends at the wall clock, its last heartbeats current. Per host: a
heartbeat every 5 minutes as a Windows sender builds it; event batches
spread over the day, each a run of Defender 5007 bookkeeping changes.
`MESSAGE` is 1 to include their rendered messages or 0 to omit them.
With event batches the mean must be positive and one batch each week
carries a new Defender detection. Each post has a 1 in 100 chance of a
byte-for-byte retry. Each ordinary batch with a predecessor has a 1 in 50
chance of repeating its events under a new `id`.

Generation resumes only at a saved day boundary. The progress file keeps
the generator version, workload, start, next day, store length and each
host's last batch so resends work across runs. Use a new case name for a
completed case, a changed workload or version, an old progress format, or
a store whose length has changed since the checkpoint.

`scripts/store-bench.py measure` starts the release receiver on the store
with a fresh process per run and reports spawn to the `records replayed`
line, spawn to `listening`, VmHWM at listening, the whole run's peak RSS
from `wait4`, exit status and the stop after SIGTERM. An early exit or
a 30-second timeout counts as a miss and repetitions continue. Runs alternate a page cache
dropped for the store (`POSIX_FADV_DONTNEED`) and a warm one.

Calibration: the pilot, five Windows servers over about two days, gave
9,686,492 bytes and 4,110 records, with replay inside the second of the
start and a service peak of 8.9 MB. Five hosts, 120 batches per host per
day and 5 events per batch on average reproduce it: 9,712,241 bytes and
4,084 records over two days. The pilot's mix of event kinds and batch
sizes is not known; the `dense` case below is the sensitivity check, with
far more event identities per byte.

### Results, 2026-12-16

Machine: AMD Ryzen 9 9950X3D2 (16 cores), 32 GB RAM, WD SN850X NVMe,
ext4, no memory limit. Build: release (`strip = true`), at commit
`4a3f23e` plus the generator. Times are the range over four runs.

| Case | Hosts | Batches per host per day | Events per batch | Days | Records | Store bytes | Spawn to listening | Peak RSS |
|---|---|---|---|---|---|---|---|---|
| pilot | 5 | 120 | 5 | 2 | 4,084 | 9,712,241 | 12 to 20 ms | 17 MB |
| month | 5 | 120 | 5 | 30 | 61,232 | 146,715,268 | 148 to 163 ms | 54 MB |
| halfyear | 5 | 120 | 5 | 182 | 371,464 | 891,527,707 | 0.83 to 0.91 s | 186 MB |
| year | 5 | 120 | 5 | 365 | 744,971 | 1,788,048,653 | 1.80 to 1.97 s | 363 MB |
| threeyears | 5 | 120 | 5 | 1,095 | 2,234,913 | 5,368,301,229 | 6.18 to 6.30 s | 1.42 GB |
| dense | 5 | 120 | 20, no message | 365 | 744,974 | 3,833,849,006 | 2.40 to 2.80 s | 488 MB |
| highvolume | 20 | 480 | 5 | 365 | 5,607,163 | 23,310,656,529 | 16.3 to 17.0 s | 3.18 GB |

Startup appended nothing in any run, and listening followed the replay
line within a millisecond: the start's own work is negligible beside
replay. On this disk a dropped cache and a warm one differ by at most
0.4 s, so replay is bound by decoding and indexing, at about 0.33 to 0.40
million records a second here (0.85 to 1.4 GB of store a second, by
record size).

Memory is about 500 to 650 bytes of RSS per record, almost all of it the
per-post retry answers and post keys; an event identity adds about 40
bytes (`dense` holds four times the identities of `year` for 125 MB more).
It grows in steps as the hash tables double, so the per-record figure
rises with size.

The `highvolume` runs first showed a stop exiting 1: the store thread
signalled that it was done only after freeing the writer, and freeing an
index of gigabytes outlasted the 1-second stop window. It now signals once
its command loop has returned and frees the writer afterwards; the stop
takes 65 ms.

### The claims' start, 2026-12-23

With `claims = true` in the config the claims read the store once more, on a
thread of their own after the receiver listens (`src/claims/service.rs`), from
where their ledger began. Same machine and generator, the `year` case
(1,788,239,312 bytes), the ledger begun at its first frame, release build at
commit `363a5ac`: 0.87 to 0.88 s over three runs with the page cache the
receiver's own replay leaves, and 2 ms for a page of the 256 open alerts.
Timed in a test that ran the service's own start on that store. Until it is
over a request waits, for up to 13 s, and a command sends it four times. The
receiver's own replay takes twice as long and has to end within 30 s, so nothing was
done about it: an index kept for claims would be one more thing to fit to the store.

### What the generated stores do not hold

They are heartbeats and Defender events alone. The histories of firewall
rules, SQL Server stops and logons take nothing from them and no alert is
held, so the replay times above say nothing of those.

### What it means for the receiver host

The receiver host has 7.9 GB RAM, about 7 GB of it available, and no swap.
Extrapolating from the generated stores at the pilot's rate gives about
1.8 GB of disk, 2 s of startup time and 0.4 GB of memory per year on the
benchmark machine. At that rate the 30-second deadline
would come after about a decade and memory sooner only if traffic is far
denser in identities. Even the high-volume year, sixteen times the
pilot's events from four times the hosts, starts in under 17 s and fits.

Two things this machine cannot show:

- **The receiver host's disk.** Startup reads the whole store, so a cold
  start takes at least its size over the disk's sequential read rate. A
  disk reading 200 MB/s spends 9 s on a 1.8 GB store before any decoding.
  The receiver's own log measures it on every start: the time from the
  start to its `records replayed` line.
- **The receiver host's CPU.** Decoding scales with single-core speed; a
  slower core stretches every time above in proportion.

### When disk-backed indexes are warranted

Not now. Revisit when the receiver's logged replay passes 15 seconds,
half the deadline, or its resident memory passes 2 GB, whichever comes
first. Before reaching for a disk-backed index, two cheaper structural
steps would cut memory: keying retries and post keys by a fixed-size
digest with the host as a small index instead of an owned string per
entry, and storing the retry answer compactly. Neither shortens replay,
which reads every record whatever the index holds; a start bounded by
the deadline at any store size needs an index persisted beside the
journal at a verified position, so startup replays only the tail.

If the store came through a storm of alerts, look first at the scan of the
open windows (next section).

## The cost of a post

One thread decides every post, so what a post costs there is what every
other post waits for. `KVAKK_COST=1 brokkr test post_cost --release
--timeout 280` (`src/ledger/cost.rs`) times the index's part: deciding the
post, checking its frame as replay would and folding it in, and what a settling
looks through when nothing is due. The append, its sync and rendering the
alerts are not in it. Replay decodes each frame and then does the check and the
fold.

### Results, 2026-12-26

The machine above, release build, one run, means over 20 to 200 posts.

By the firewall rules remembered of the host. Before is the same test at
commit `3afca69`, where each history that needed the body parsed it for itself
and the whole memory of the rules was copied for every events post:

| Rules | Post | Decide, before | Decide | Fold, before | Fold |
|---|---|---|---|---|---|
| 0 | 1 System event | 8.9 us | 3.2 us | 6.1 us | 1.3 us |
| 0 | 500 System events | 3.2 ms | 0.79 ms | 2.0 ms | 0.07 ms |
| 10,000 | 1 Defender event | 370 us | 1.5 us | 1.2 us | 0.8 us |
| 10,000 | 1 System event | 380 us | 2.6 us | 6.8 us | 1.0 us |
| 10,000 | 1 rule added | 381 us | 359 us | 13.5 us | 5.0 us |

A post with a rule event still copies the memory to judge it, 0.35 ms at
10,000 rules, so that the code that judges it is the very code that takes in the
stored post.

By the open R5 windows, a heartbeat of any host: each frame looks at every
window, and so does each settling.

| Windows open | Fold | Settling |
|---|---|---|
| 0 | 1.1 us | 0.1 us |
| 1,000 | 3.9 us | 2.0 us |
| 10,000 | 49 us | 36 us |
| 100,000 | 0.53 ms | 0.42 ms |
| 500,000 | 11 ms | 7.6 ms |

A sender that posts 500 new alerts at once, again and again, so that as many
windows end with each post as it opens:

| Every | Windows open | Check | Fold | Settling |
|---|---|---|---|---|
| 100 s | 18,000 | 0.33 ms | 0.31 ms | 0.07 ms |
| 10 s | 180,000 | 0.37 ms | 2.9 ms | 1.6 ms |

100,000 windows that each counted a repeat and end together take four batches
of summaries: 48 ms to find them, 85 ms to check and fold the four.

### Why the windows are not kept by when they end

A window opens with an alert, or follows one that counted repeats, and lasts an
hour unless configured. A thousand of them, about as many different alerts as
an owner has had in an hour or two, cost 4 us a frame and 2 us a settling. The
scan becomes most of what a frame costs the index at the last storm above:
4.3 million alerts a day, which add about 24 s of folding to every later start,
an estimated 22 s of it the scan. That takes an owner who lets the storm go on
for the day. An order by when windows end has to cover both ends of each,
because the clock can be set back; in the plainest form that is two more sets
holding every window's key.
