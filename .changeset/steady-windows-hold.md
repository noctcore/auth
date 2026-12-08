---
'@noctcore/auth': patch
---

The `CounterStore` conformance case "counts hits and never extends the window" no longer fails on a slow machine.

The case compared two `resetAt` values within a fixed 150 ms, which a stalled call could exceed on a loaded runner. It now bounds the difference by the measured duration of the calls, so only a store that moves the window end can fail it.
