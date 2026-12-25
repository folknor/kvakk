# Sharing out the alerts

When something happens on one of your servers, kvakk sends an alert to the
phone. Each of those messages is called a **kvakk**. The commands here let you
see which ones nobody has dealt with yet, say "I'm on it", and write down what
it turned out to be.

You claim an alert before you work on it, so that two people never spend the
night on the same one. Only one can hold it. Everyone else is told who does.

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

Run `kvakk renew 4zgswj` now and then. Each time gives you 15 minutes from that
moment. It works from 5 minutes after the last time.

If you forget, you don't lose your work. The alert becomes free for others to
take, but until someone does you can still renew the claim or resolve the
alert. If somebody did take it, you are told so.

A claim lasts 24 hours at most. After that, release it and claim again.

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

## Read what was decided

On the receiver, in its directory and as its user:

```
$ kvakk --verdicts
2026-12-23 15:28 UTC  harmless, by kim on ops
  | Our own test file
  NSt90AskaNZx-a31d13e563c0a304  2026-12-23 15:28 UTC  qa: critical
      | malware detected, Threat Name "Trojan:Win32/Session.0", Path "file:_C:\\
      | Users\\alice\\Downloads\\0.exe"
```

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

Only allow a machine you trust: whoever uses it can read every alert, and
resolve it. The list starts with the first alert after you allowed the first
machine. Older ones are not on it.

## In a script

Every command takes `--json`. They exit with 0 when it is done, 1 when kvakk
said no, 2 when the command was typed wrong, 74 when something could not be
read or written on this machine, and 75 when it is not known to be done or
should be tried later.

`kvakk --help` lists the commands, and each explains itself, as in
`kvakk claim --help`. The exact rules are in
[The claim commands](../reference/protocol.md#the-claim-commands).
