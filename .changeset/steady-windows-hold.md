---
'@noctcore/auth': patch
---

The `CounterStore` conformance cases for the window end no longer fail on a slow machine.

The "never extends the window" and decrement cases compared two `resetAt` values within a fixed 150 ms, which a stalled call could exceed on a loaded runner. They now measure the call time and compare against it. A store that moves the window end still fails at any call speed, and a run too slow to tell the two apart measures again, then fails instead of passing unchecked.
