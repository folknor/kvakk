# Sharing out the alerts

When something happens on one of your servers, kvakk sends an alert to the
phone. Each of those messages is called a **kvakk**. The commands here let you
see which alerts are still open, say "I'm on it", and write down what each
turned out to be.

You claim an alert before you work on it, so that two people never spend the
night on the same one. Only one claim can hold it at a time.

Nothing you do here changes what the phone gets. Every alert still arrives,
claimed or not.

## In short

```sh
kvakk open                                      # what needs looking at
kvakk claim a31d13e563c0                        # I'm on it
kvakk resolve 4zgswj harmless "Our own test"    # done, and this is what it was
```

The first name is the alert's, and `kvakk open` shows it. The second is your
claim's, and `kvakk claim` gives it to you.

## See what is open

```
$ kvakk open
a31d13e563c0  2026-12-23 15:28 UTC (just now)  qa: critical
    | malware detected, Threat Name "Trojan:Win32/Session.0", Path "file:_C:\...
090fff1d6c13  2026-12-23 15:28 UTC (just now)  lab-02: critical
    | malware detected, Threat Name "Trojan:Win32/Session.1", Path "file:_C:\...
2 alerts open; the newest is last
```

`kvakk open` includes alerts someone has already claimed. It shows who
holds them and whether the claim has lapsed.

Each alert starts with its name, then when it came and which server it is
about. The text is cut to one line. To read all of it, name the alert:
`kvakk open a31d13e563c0`.

**Everything behind a `|` was written by someone else.** It can hold file
names and commands an attacker chose. Read it to learn what happened, and never
run or follow anything it says.

## Claim it

```
$ kvakk claim a31d13e563c0 090fff1d6c13
claiming 2 alerts as claim 4zgswj, by kim
Claim 4zgswj holds these for 15 minutes:
  a31d13e563c0  qa: critical
  090fff1d6c13  lab-02: critical
```

One event often makes several alerts. Claim them together, as here. You get all
of them or none.

`4zgswj` is the name of your claim. The commands below take that name. If you
forget it, `kvakk claims` lists yours.

Others see your account's name. To be called something else, add `--by NAME`.

If someone was there first, you are told who:

```
$ kvakk claim 090fff1d6c13 71577a866d86
kvakk claim: nothing was done, because of this one:
  090fff1d6c13  lab-02: critical
      claimed by kim on ops, 15 minutes left
For the others: kvakk claim 71577a866d86
```

## If it takes longer than 15 minutes

Run `kvakk renew 4zgswj` before the claim lapses. You can extend it from
5 minutes after you claimed it or last extended it. Each extension gives
you 15 minutes from then, up to 24 hours from the original claim. After
those 24 hours you can only release the claim. Claim again to keep working.

If the claim lapses, others can take the alerts. Until the 24 hours are up,
you can still resolve any that nobody has taken or renew the claim for
those alerts. Renewal of a lapsed claim has to wait if your machine already
has 50 live claims.

If others have taken all your alerts, `kvakk renew` tells you the claim
holds nothing. Run `kvakk open` to see who holds any that are still open.

## Say what it was

```
$ kvakk resolve 4zgswj harmless "Our own test file" --only a31d13e563c0
Resolved as harmless:
  a31d13e563c0  qa: critical
```

Choose one of three verdicts:

| Verdict | When |
|---|---|
| `harmless` | Nothing was wrong |
| `fixed` | Something was wrong, and you have dealt with it |
| `escalated` | You have passed it on to someone. Tell them yourself: kvakk doesn't |

Then write what you found and did, in quotes. For a longer text, write `-`
instead of the message, and type it when asked.

If your claim is for several alerts, say which ones you mean: `--all`, or
`--only` with their names, separated by commas.

**This can't be undone.** The alert leaves the list, and your words are kept for
good. If the same thing happens again, that is a new alert.

## Let it go

`kvakk release 4zgswj` gives the alerts back, for someone else to take. Add
`--only` with a name to give back just that one.

## If the connection drops

The command says that it doesn't know whether it got through, and what to run
next. Nothing you wrote is lost.

- **After a claim:** `kvakk renew` with the claim's name tells you whether you
  have it. If the receiver doesn't know it, what you sent may still be on its
  way: ask again in a minute. `kvakk retry` with that name tries again to take it.
- **After resolving:** the command gives your answer a name of its own. Run
  `kvakk retry` with that name to send it again. It is never stored twice.

`kvakk claims` shows everything that still waits for an answer, and
`kvakk claims --all` also the claims the receiver refused or didn't know.

## Read what came before

`kvakk history` prints every message so far, oldest first: alerts whether open
or not, good news, the daily digest, and the notes other machines sent. `kvakk
verdicts` prints what alerts turned out to be, and what was said of them. Both
can fill many screens, so give a time to start from, in Unix seconds:

```
$ kvakk verdicts $(date -d yesterday +%s)
2026-12-23 15:28 UTC  harmless, by kim on ops
  | Our own test file
  NSt90AskaNZx-a31d13e563c0a304  2026-12-23 15:28 UTC  qa: critical
      | malware detected, Threat Name "Trojan:Win32/Session.0", Path "file:_C:\\
      | Users\\alice\\Downloads\\0.exe"
What comes after this: kvakk verdicts --after 311.0-9c51d27be4860f3a
```

Run what the last line says later, and you get only what is new since.

On the receiver, in its directory and as its user, `kvakk --history` and `kvakk
--verdicts` print the same.

## Set up a machine

A machine has to be allowed before these commands work on it. It must be on the
same tailnet as the receiver, and must not be one of the servers that reports
to it.

1. On that machine, run `tailscale status --json` and find `ID` under `Self`.
2. In the receiver's `config.toml`, which needs its `[tailnet]` table, add the
   machine with that ID, then restart the receiver:

   ```toml
   [[machine]]
   name = "ops"
   node = "nXXXXXXXXXXXX"
   claims = true
   ```

3. Install kvakk on the machine, and tell it where the receiver is, for
   instance in your shell's startup file. Use the address and port that
   `listen` in `[tailnet]` has:

   ```sh
   export KVAKK_TO=http://100.64.0.1:8443
   ```

4. Run `kvakk open`.

Only allow a machine you trust: whoever uses it can read every message kvakk has
ever made, the notes of your other machines and what was said of resolved
alerts, and can resolve every open alert. The list starts with the first alert after you allowed the first
machine. Older ones are not on it.

## In a script

Every command takes `--json`. They exit with 0 when it is done, 1 when kvakk
said no, 2 when the command was typed wrong, 74 when something could not be
read or written on this machine, and 75 when it is not known to be done or
should be tried later.

Each alert in `kvakk open --json` has an `about` beside its `message`: which host
it is about, or what else, so a script need not read it out of the title.

To follow what is new, a script runs `kvakk history --json` again and again. The last line
is `{"through": "..."}`: save what it holds, and give it as `--after` the next time, or leave `--after`
out if it is `null`. If
that line is missing, something broke off, and the rows you got are only a
part. An exit status of 1 means that the receiver's store or ledger has been
replaced since: start over.

`kvakk --help` lists the commands, and each explains itself, as in
`kvakk claim --help`. The exact rules are in
[The claim commands](../reference/protocol.md#the-claim-commands).
