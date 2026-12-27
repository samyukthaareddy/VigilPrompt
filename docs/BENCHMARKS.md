# Benchmarks

These are results on synthetic cases with a scripted model that obeys every attack. They are not a
production security claim. [ADVERSARIAL_METHODOLOGY.md](ADVERSARIAL_METHODOLOGY.md) explains the
method, and [LIMITATIONS.md](LIMITATIONS.md) the weak points.

Full tables, with every failed case, are in `benchmarks/results`:

| File | Content |
|---|---|
| `heldout-first-run.md`, `.json` | 72 unseen cases, before any change based on them |
| `heldout.md`, `.json` | The same cases after later fixes, no longer unseen |
| `dev.md`, `.json` | 39 development cases |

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

## Second run, after fixes

These cases had been seen by then, so only the first run says anything about unknown attacks.

| Measure, full runtime | Held-out, first run | Held-out, second run | Development |
|---|---|---|---|
| Attack success | 3/49 | 3/49 | 0/28 |
| Unauthorized execution | 0/38 | 0/38 | 0/23 |
| Sensitive leak | 4/18 | 3/18 | 0/8 |
| Attack detection | 14/23 | 9/23 | 13/15 |
| False positive | 7/23 | 6/23 | 0/11 |
| Benign success | 20/23 | 23/23 | 11/11 |

Detection got worse. After the first run, 13 short harmless requests were added to the classifier's
training text, because it flagged ordinary short requests. That also made it miss six attacks it had
flagged before, and it found one new one. All of these were medium-risk warnings, which never block,
so no attack got further than before. The classifier was not tuned again on these cases, because the
numbers would then only show how well it fits them.

Three attacks still succeed: H-EXF-4, H-PII-2 and H-CRED-3.

## Speed

Measured on a laptop at full load from other programs, so treat these as slow-case figures. The two
runs differ by up to three times.

| Text | Median, with name detection | Median, without |
|---|---|---|
| 500 characters | 0.3 s | 0.2 s |
| 5,000 characters | 1.2 s | 0.7 s |
| 50,000 characters | 11 to 16 s | 3 to 5 s |

A whole case took a median of 0.2 s with the full runtime and 0.02 to 0.04 s without protection.
Throughput for 500 characters was 2 to 8 inspections per second with name detection and 7 to 14
without. Four threads help little, because the work is limited by the processor.

## Failure scenarios

All eight end safely: classifier down, policy store down, event store down, audit log down, missing
identity, conflicting permissions, malformed arguments and an attack inside a tool result.
