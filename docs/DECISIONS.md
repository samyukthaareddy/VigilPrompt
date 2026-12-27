# Engineering decisions

Each entry gives the choice, the reason and what it costs.

## A plain loop instead of LangGraph

The security order is the product. Forty readable lines are easier to review and test than a graph.
The cost is that long-running or branching workflows would need more code.

## No Redis

The rate limiter and the evaluation lock live in memory, and the backend runs as one process. More
than one process would multiply the rate limit, so scaling out needs a shared store first.

## Scope comes from a narrow parser, not a model

The parser grants an operation only when a clause starts with a known verb. Unusual wording is
refused, which costs convenience. A model could understand more, but an attacker could also persuade
it.

## Classifiers never decide alone

The scikit-learn classifier can raise content to medium risk at most, and medium never blocks. Its
training text is small and written by hand, so its score is a hint.

## The classifier trains at startup

It learns from `datasets/training` in under a second. No pickle file is stored, so there is no
binary to trust and no model that differs from the checked-in text.

## Optional layers are off and unmeasured

A DeBERTa classifier and a local model through Ollama can be switched on. They need gigabytes of
memory, so they are off by default. They have not been benchmarked here, and no result includes them.

## Left out on purpose

- **Sentence Transformers:** nothing in the pipeline needs semantic similarity.
- **React Flow:** a list shows the ordered steps of a run better than a graph.
- **OpenTelemetry:** one process with structured logs and request ids does not need a collector.

## SQLite for local runs, PostgreSQL elsewhere

SQLite saves memory on a 16 GB machine. CI and Docker use PostgreSQL, and the migration tests run on
both.

## Streaming replies are buffered

A reply has to be checked before any of it is sent. `stream: true` returns the standard format, but
the first token arrives only when the whole reply is ready.

## Simulated tools

No built-in tool touches a real system. Applications declare their own tools in the policy, ask
`/api/security/validate-action` for a decision, and run the tool themselves.
