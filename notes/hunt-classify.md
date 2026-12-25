# Classification review

I traced classification through commit, replay and rendering. The Linux
reporter check below used a mocked command result. The Rust findings are
from reading the code and tests. I did not run the build or test suite.

## A case-only staff edit counts one linked logon twice

`reference/protocol.md`, "Linked tokens", requires matching staff status
and byte-identical event fields. "Logons" makes the configured account
case-insensitive and preserves its spelling for the digest.

Take a reciprocal pair of otherwise identical eligible 4624s one tenth
of a second apart. Store the first with staff entry `D\Alex`. Restart
with that entry written `D\ALEX` and receive the second half in the next
post. Leave both events' account fields unchanged. Both qualify as staff.
The expected result is one staff count under the first spelling and a
stored-only second half. Instead the digest gets two rows of one each.

In `src/logins.rs`, `by_account` returns the configured spelling.
`tokens` passes it to `token`, which includes its exact bytes in
`Token.context`. Replay in `src/ledger.rs` reconstructs the first
candidate with the old spelling. The second fails `Token::mates` solely
on the label. The same distinction affects a known RDP entry whose
account spelling changes while its address stays the same.

Separate matching identity from the display label. Keep the exact event
comparisons and distinguish known program entries by their actual matching
rules. Test a restart between halves and another after the pair, including
a genuinely changed status as a negative control. Preserve earlier stored
decisions when rebuilding the unmatched queue. In particular, consuming
two historical first halves under a new comparison would change the
evidence available to later posts.

## A disabled Tamper Protection requirement can still produce a clearing

`reference/protocol.md`, "POST heartbeat", says a rule the config stops
checking is never reported cleared. The code distinguishes dropping the
requirement from later observing protection on. The text misses that
distinction.

Open a TamperOff episode with a current false reading on a host that
requires it. Restart with `tamper = false`. A further false reading leaves
the episode alone, as the ledger test
`the_tamper_expectation_is_fixed_at_commit` would suggest. Now send a
current true reading with the requirement still off.

`rules::state` consults the expectation when opening. In contrast,
`StateRule::is_recovered` tests only for a true reading. The ledger sends
that live key to `Windows::decide`, which records a clearing for the open
episode. `rules::shown` emits it at Info. The existing test checks the
findings alone and never exercises the true reading or the clearing.

I would keep the positive-evidence behavior and correct the protocol.
The config edit itself proves nothing, but a current true reading proves
the condition ended. Test the clearing and a subsequent relapse after
re-enabling the requirement.

## A pool's reported fault disappears when capacity is unreadable

Requirements point 18 and the protocol's "Linux storage" give pool health
and fill separate rules. They become inseparable before classification.
In `reporters/linux/kvakk_linux.py`, `pools` skips the entire row when
capacity cannot be parsed. I called it with a successful mocked listing
containing these two tab-separated rows.

```text
tank    123    FAULTED    -
backup  456    ONLINE     50
```

The reporter warned locally about capacity and returned only backup.
This verifies the parser behavior for that input. I did not establish
which zpool versions or pool states produce that spelling in service.

`heartbeat_body` sends the reduced array. It conforms, so the heartbeat
can become current. `rules::state` gets no chance to classify the explicit
FAULTED reading. An existing episode stays open, but a first observation
produces no pool alert. A separate ZED event is independent.

The deployed pool object requires integer `used`. Do not substitute zero,
which could clear a real fill episode. First try an independent capacity
read. For persistent partial readings, a compatible extension could carry
health separately for pools absent from the full array. Deploy receiver
support first, then have the reporter send those partial observations.
Test that an existing fill episode survives both failed and recovered
health readings without capacity.

## The documented one-address rule is ambiguous in configuration

Requirements point 11, the README and "Known logons" describe one expected
address per account on a host. `LoginRules::known` enforces uniqueness of
the account and address pair. Two entries with the same folded account
and different addresses load. Both are used by `Logins::known`. The
existing duplicate test covers two spellings of the same address.

This matters when replacing a workstation. Leaving the previous row in
place is accepted as an additional configured source. Decide whether one
address is a host-level invariant or just the shape of each entry. If the
former, diagnose repeated folded accounts at load and check existing
configs before rollout. If multiple addresses are intended, document the
set and test two distinct sources for the same account.

## Two smaller contract issues

- `src/numbers.rs` describes registry data as unsigned decimal or hex
  digits after the prefix. The decimal branch checks every byte, while
  the hex branch passes a nonempty suffix directly to
  `u64::from_str_radix`, which accepts a leading plus. Thus `0x+10`
  becomes 16, including in the 5007 value renderer in `src/text.rs`.
  Use the same ASCII hex digit check as the linked-token and ZED GUID
  readers. Cover both prefix cases, signs, leading zeros and overflow.
- The bounds claimed for staff and known rows in `src/digest.rs` and
  `src/record.rs` apply to one loaded configuration. A digest window
  spans restarts. One hundred distinct staff labels before a config
  replacement and one new label afterwards produce 101 rows on a host
  kept in the watch. Replay accumulates the stored labels and the rows
  collector emits them all. This is correct for historical accounting.
  Correct the bound comments and test the window across a reload. Keep
  every stored label. The separate rendered line limit in
  `reference/delivery.md` still applies.

The introductory comments in `src/sysmon.rs` also predate known
processes. They call every non-stop event critical, while
`rules::classify_fields` and the protocol agree that a matching Sysmon 1
is counted. The implementation agrees with the detailed contract here.
