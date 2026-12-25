1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

## INGRESS-002 - A clean shutdown can overtake a refusal after the client leaves

Source scope: ingress.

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

No broad rewrite is needed for these findings. The structural change with
the most direct reliability benefit is to make the server account for
refusal work until the writer owns it, independently of the lifetime of
the HTTP response.

## INGRESS-004 - The digest can permanently miss a batch of 401s

Source scope: ingress.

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
