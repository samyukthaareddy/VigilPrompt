# Project status

Last updated: 27 December 2026. Version 0.1.0.

All phases of the [implementation plan](IMPLEMENTATION_PLAN.md) are implemented. This is a
demonstration project. It has not been audited by a third party or used in production.

## Verified

| Area | How |
|---|---|
| Backend | Full Pytest suite, Ruff and strict Mypy |
| Dashboard | Component tests, plus every page checked in a browser with real data, on a narrow screen and in dark mode |
| Docker | The three containers start, and a held email is approved by a second person and runs once |
| Attack evaluation | [Benchmarks](BENCHMARKS.md) with stored results |

## Not verified

- The optional DeBERTa and Ollama detection layers have not been benchmarked.
- The Ollama and OpenAI-format model clients were tested with simulated replies, not with a real
  model.
- No load test beyond parallel detection on one computer.

## Found and fixed during testing

| Finding | Fix |
|---|---|
| One message with a verb and a long row of dashes could freeze the server | Rules no longer backtrack, with tests |
| Repeated month names slowed the date recognizer | The month length is limited |
| Unclosed HTML comments or hidden elements could keep the server busy for minutes | Linear scans, with tests at the size limit |
| Harmless hidden elements could use up the inspection limit and shield a harmful one | The limit counts findings only |
| Images in reference style or HTML could carry data out of a reply | All images and link definitions are removed |
| An address match ran past the postcode | The match ends at the postcode |
| Phone numbers written in pairs were missed | Added a recognizer |
| Questions about prompt leaks were blocked | Third-person wording is only flagged |

## Open

- The classifier misses more held-out attacks since it was made quieter on short requests, see
  [BENCHMARKS.md](BENCHMARKS.md)
- The bypasses in [LIMITATIONS.md](LIMITATIONS.md)
- A shared rate limiter, before running more than one backend process
- Expiry dates for API keys
