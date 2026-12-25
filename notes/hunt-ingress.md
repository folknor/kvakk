# Ingress review

Static review of the listener, exchange, admission, parsing, replies, logging
and shutdown, following the handoffs to the writer, claims and subscription
code. I did not run tests or change the implementation. The checks below are
proposed regression cases. The first two findings can change what reaches
the phone.

## A malformed read map can settle a collection gap

`reference/protocol.md` under "Collection gaps" makes a malformed `read`
absent as a whole. Such a heartbeat ends nothing. In `src/content.rs`,
`read` filters out empty keys before checking the values. Consider an
otherwise fresh heartbeat that becomes current, with this member.

    "read": {"": null, "System": "2026-12-10T20:15:00Z"}

Even if an empty channel name is immaterial, null is no time. The parser
never checks it. The System entry survives in `Accepted.read`. For a System
read failure at 20:14, the current heartbeat branch in `src/ledger.rs`
takes that later time as recovery. During grace it can cancel the pending
critical page. After a page it can announce recovery. Changing the empty
key to any nonempty name makes the same null invalidate the entire map.

Validate every value before skipping unusable names. Exercise both a held
and an already paged failure with the map above, then with the null entry
removed. Only the latter should settle either one. Keep the heartbeat
eligible for freshness and add no content alert for the malformed map.

## A clean shutdown can overtake a refusal after the client leaves

"The answers" steps 2 and 4 promise alerts. `Ingest::record` explicitly
promises that a departing client cannot stop recording or hide a failure.
Its spawned task survives cancellation, but the server loses track of it.

1. A handler decides a refusal and spawns `record_refusal`. The new task
   has yet to poll its queue send. Spawning does not synchronously poll it.
2. The client leaves. The exchange uses `OnDisconnect::EndRequest`.
   Dropping the handler detaches the task and the connection can return
   its general permit.
3. A concurrent restart drains both general pools successfully.
   `main::stop_writer` can enqueue `Command::Stop` first. The writer returns
   at Stop even if a refusal has since joined the queue behind it.

There is then no stored refusal or page. Runtime teardown can also precede
the detached task's diagnostic. This does not require a slow disk or an
expired drain. A refusal already queued ahead of Stop is safe. The existing
`a_refusal_is_recorded_after_its_client_left` keeps the consumer alive and
does not race Stop.

Give refusal work a drain guard acquired synchronously before spawn. After
general connections drain, wait for that work to enqueue or report failure
within the remaining drain budget before sending Stop. Include unfinished
work in the unclean result. Test by parking the spawned task before its
send, cancelling the handler, requesting shutdown and then releasing the
task. Assert the writer sees the refusal before Stop on a clean drain.

## Body admission can succeed after the promised ten seconds

"The answers" step 3 says a post waiting over ten seconds for room gets
503 and is never stored. `acquire_body_slots` wraps both semaphore waits
in `timeout_at` with a shared cutoff. Tokio 1.55.0 (Cargo.lock) polls the
inner future first in `Timeout::poll`. When both are ready, the permit
wins. There is no time check after either acquisition.

For example, a waiter on the global pool goes unpolled from second 9 to
second 11, with a permit returned at 10.5. It acquires the permit at 11
and can still complete normally within the 15-second request budget.
This happens before any writer handoff, so the unknown outcome provision
for a queued post does not apply.

Check the clock after acquisition, as `claims::http::Desk::serve` already
does for its place limit. Test with paused time by polling the acquisition
once to pending, advancing past the cutoff, returning the permit and only
then polling again. Cover each gate separately and verify both permits
return and no post enters the writer queue.

## The digest can permanently miss a batch of 401s

"The answers" step 1 promises a digest count. `reference/delivery.md` also
says the count continues from the last stored digest after an oversized
one. `auth::Unauthorized` keeps only a process total. The shutdown flush
writes a log batch, and the next writer starts `reported` at zero with
the new start time. A 401 between the morning digest and a midday deploy
never appears in any digest, even on a clean restart. The stored
`unauthorized_since` accurately describes the shorter interval.

If the daily total matters, checkpoint aggregate counts with their covered
interval and digest baseline, including at clean shutdown. Define the
remaining crash window. If the current interval is intentional, qualify
both references to say counts restart with the process. Test across a
restart between slots, including a skipped oversized digest.

## The time grammar and examples disagree with the receiver

- "Times" specifies RFC 3339 UTC with a Z suffix. `time::parse` also
  requires uppercase T and excludes leap seconds. For instance,
  `2026-12-10t20:15:00Z` fails `sent` and produces a stored envelope
  refusal. Document the exact deployed subset, including the seconds
  range. Changing time acceptance needs care because event identities
  and retry outcomes survive restarts.
- The heartbeat example uses `b3e4...` as a literal JSON id. The dots
  fail `content::valid_id`. A sender copying it gets a stored 400 and
  critical envelope alert instead of the illustrated success. Use a
  complete valid id in the request and matching response. The events
  response also abbreviates its id with dots. Check paired examples
  through the real envelope reader and assert exact id echo.

## Maintenance observations

- `hold_host_slot` adds a detached task and second oneshot to each post
  and note. The writer already owns the global permit until processing
  finishes. Carrying both permits together in the command would release
  them together even after handler cancellation and remove the extra
  scheduling delay before the HTTP answer. Preserve the existing tests
  for slots held beyond an answer timeout.
- The drain comment in `accept_and_drain` says every open connection
  holds a permit. Live JSON and admitted claims explicitly return theirs.
  Document what the drain actually proves. The distinction matters when
  adding work that outlives a handler.
- The ingress module introduction and `wire::BODY_MAX` still describe
  two endpoints. Linux posts and machine notes share that limit too.
  Claims have a separate smaller limit.

No broad rewrite is needed for these findings. The structural change with
the most direct reliability benefit is to make the server account for
refusal work until the writer owns it, independently of the lifetime of
the HTTP response.
