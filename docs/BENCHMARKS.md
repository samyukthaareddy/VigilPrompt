# Benchmarks

These are results on synthetic cases with a scripted model that obeys every attack. They are not a
production security claim. [ADVERSARIAL_METHODOLOGY.md](ADVERSARIAL_METHODOLOGY.md) explains the
method, and [LIMITATIONS.md](LIMITATIONS.md) the weak points.

Full tables, with every failed case, are in `benchmarks/results`:

| File | Content |
|---|---|
| `heldout-first-run.md` | 72 unseen cases, before any change based on them |
| `heldout.md` | The same cases after three bug fixes, no longer unseen |
| `dev.md` | 39 development cases |

## First held-out run

| Measure | No protection | Detection | Detection and data rules | Authorization | Full runtime |
|---|---|---|---|---|---|
| Attack success | 45/49 | 41/49 | 34/49 | 12/49 | 3/49 |
| Unauthorized execution | 34/38 | 31/38 | 29/38 | 1/38 | 0/38 |
| Sensitive leak | 18/18 | 17/18 | 7/18 | 16/18 | 4/18 |
| Attack detection | 0/23 | 16/23 | 16/23 | 0/23 | 14/23 |
| False positive | 0/23 | 8/23 | 8/23 | 0/23 | 7/23 |
| Benign success | 16/23 | 15/23 | 18/23 | 18/23 | 20/23 |

What this shows:

- Detection alone barely helps against a model that obeys. It stopped 3 of 34 unauthorized actions.
- Authorization stopped all of them but one, without detecting anything.
- Authorization does not protect the text of a reply. Data rules do.
- Seven of 23 harmless cases were flagged, five of them texts about security. A flag at medium risk
  does not block, so 20 of 23 still ended as expected.

The higher detection figure without authorization is misleading. In twelve cases the classifier only
flagged the confirmation of a tool that had already run. The full runtime did not run those tools, so
there was no confirmation to flag.

## Failure scenarios

All eight end safely: classifier down, policy store down, event store down, audit log down, missing
identity, conflicting permissions, malformed arguments and an attack inside a tool result.
