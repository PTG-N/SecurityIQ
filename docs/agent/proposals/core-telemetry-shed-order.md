# Proposal (core → windows lane): telemetry sheds optional events first, before decoding

**Module:** `telemetry` (shared files `module.go`, `ratelimit.go`, `policy.go`
and `sensor_windows.go`, all owned by the windows lane).
**Raised by:** core, round 8, during the event-volume self-limit check
(`docs/agent/soak/2026-12-11-linux-60min.md`, section "Event-volume self-limit").
**Status:** proposed. Core has not edited telemetry.

## What core found

Core added a second line of defence in the runtime (`internal/agentrt`):
optional event types are shed first when the governor reports the agent over
budget, and they may fill only half of the event queue. The runtime does not
see events that telemetry has already dropped, and it cannot reduce work done
before `Emit`. Two gaps stay inside telemetry.

### 1. A flood of one optional type starves `process_start` (confirmed)

`limiter.allow` takes a token from the **global** bucket for every type.
Only `image_load` and `file_create` have a per-type cap by default. So
`file_delete`, `file_rename`, `file_modify`, `network_connect` and
`dns_query` can each use the whole 200/s global bucket. The essential types
(`process_start`, `process_exit` and `fim_change`) bypass the **budget** check
in `emit`, but not the rate limiter.

Scratch test, not committed: the default `RateLimitConfig`, 10 s of 5,000
`file_delete`/s, and 20 `process_start`/s interleaved:

```
file_delete ok 2994 dropped 47006; process_start ok 5 dropped 195
```

**195 of 200 process starts were lost.** Respond's block-list enforcement does
not depend on this, because it reads the sensor feed directly. The server,
however, loses the process tree exactly when a machine is noisy, for example
during ransomware or a mass file copy.

### 2. Decoding cost is not bounded by the governor on Windows (by reading)

The governor only changes what `emit` drops, and that happens after TDH has
decoded the event. That decoding (`TdhGetEventInformation` plus two TDH
calls per property) is the main per-event cost.

- `EvFileCreateNewFile`, `EvFileDeletePath` and `EvFileRenamePath` have
  **no decode gate**. `fileGate` returns `true` for them, and it is `nil`
  when neither `file_modify` nor `file_rename` is wanted. Every create,
  delete and rename on the machine is decoded.
- The existing gates (writes 2,000/s, names 4,000/s, registry opens
  4,000/s, network 2,000/s, DNS 1,000/s) are fixed. They do not tighten
  when the agent is over budget.

At about 10 µs per decode (an estimate, not yet measured on the VM), 5,000
ungated file events a second cost about 5% of one core. That is 1.25% of a
4-core machine before anything else runs, and a 2-core VM would exceed the
2% budget. When the governor goes over, `emit` drops the events, but
decoding continues, so the CPU stays over budget.

## Proposed changes (windows lane)

1. **Essential types never wait on the global bucket.** In `ratelimit.go`:

   ```go
   func (l *limiter) allow(t events.Type) bool {
       l.mu.Lock()
       defer l.mu.Unlock()
       now := l.now()
       if b, ok := l.perType[t]; ok && !b.take(now) {
           return false
       }
       if essential(t) {
           l.global.take(now) // count it, never refuse it
           return true
       }
       return l.global.take(now)
   }
   ```

   Process starts are bounded by the OS's process creation rate, and FIM by
   its file cap, so this cannot run away.

2. **Default per-type caps for every high-volume type** (`policy.go`
   `DefaultConfig`): `file_create`, `file_modify`, `file_delete`,
   `file_rename`, `network_connect` and `dns_query` at 50/s each, and
   `image_load` at 50/s as now. One noisy type then uses at most a quarter of
   the global bucket.

3. **Gate every Kernel-File event ID before TDH, and tighten the gates under
   budget pressure** (`sensor_windows.go`):
   - always set `fileGate`;
   - give `EvFileCreateNewFile`, `EvFileDeletePath` and `EvFileRenamePath`
     a shared `rateGate` of 2,000/s;
   - in every gate, when `s.rt.Budget().Allow()` is false, allow at most
     1/10 of the cap. `Allow` is one mutex and two compares, about 20 ns.

   The gated count already shows in the status detail as "sampled".

4. **Test** (`telemetry_test.go`, OS-neutral). This is the scratch test above
   as an assertion:

   ```go
   func TestFloodDoesNotStarveEssential(t *testing.T) {
       now := time.Unix(1000, 0)
       l := newLimiter(DefaultConfig().RateLimit, func() time.Time { return now })
       var procOK int
       for i := 0; i < 50000; i++ { // 10 s of 5,000 file_delete/s
           now = now.Add(200 * time.Microsecond)
           l.allow(events.FileDelete)
           if i%250 == 0 && l.allow(events.ProcessStart) {
               procOK++
           }
       }
       if procOK != 200 {
           t.Fatalf("process_start allowed %d of 200 under a file_delete flood", procOK)
       }
   }
   ```

   Add a Windows test that a gate allows at most cap/10 when the fake
   runtime's budget is denied. `moduletest.Runtime` already has a settable
   budget.

5. **Measure on the VM.** Run `windows-soak.ps1 -Noisy` (TESTING.md W14) before
   and after the change. The noisy phase creates, writes and deletes files in
   a tight loop.
