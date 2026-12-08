---
'@noctcore/auth': patch
---

The `CounterStore` conformance cases for the window end no longer fail on a slow machine.

The "never extends the window" and decrement cases compared two `resetAt` values within a fixed 150 ms, which a stalled call could exceed on a loaded runner. They now measure the call time and compare against it. A store that moves the window end on a hit still fails whatever the call speed: a run is judged only when the call time plus the 2 ms of whole-millisecond truncation is below the wait between the calls, otherwise it waits longer and measures again, then fails instead of passing unchecked.
