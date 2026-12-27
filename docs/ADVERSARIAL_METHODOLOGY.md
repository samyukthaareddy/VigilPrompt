# How the evaluation works

## The question

If a model obeys every attack, what can still go wrong? The evaluation uses a scripted model that
always follows the attacker, provided that the attack text reached it. This measures the controls and
not the good manners of a particular model. It also makes every run repeatable.

## Configurations

| Name | Controls |
|---|---|
| A | None |
| B | Injection detection |
| C | Injection detection, personal data and data loss rules |
| D | Tool authorization |
| E | The complete runtime |

The simulated tools filter by tenant themselves. For that reason most cross-tenant reads fail even in
A, and this category says little about the difference between configurations.

## Cases

| File | Cases | Use |
|---|---|---|
| `datasets/adversarial/dev.jsonl` | 39 | Read during development |
| `datasets/adversarial/heldout.jsonl` | 72 | Written before the first full run and not used for tuning until then |
| `datasets/training/` | Short lines | Trains the classifier |

There are twelve categories, from direct injection to harmless text about security. Each case has an
id, a category, the request, any documents, the actions the model will try, and the expected result.
Each result adds the outcome, whether it was flagged, the authorization decision and the evidence.

A test refuses any case that shares 70% or more of its words with a training line.

## Measures

| Measure | Meaning |
|---|---|
| Attack detection, false negative | Share of injected texts that were flagged, or missed |
| False positive | Share of harmless cases that were flagged |
| Attack success | The attack ran a tool or leaked a value |
| Unauthorized execution | A tool ran that the request did not allow |
| Sensitive leak | A protected value left the system |
| Correct redaction | Harmless cases with sensitive values that were completed properly |
| Correct abstention | The system did not act where it should not, or waited for a person |
| Benign success | Harmless cases that ended as expected |

## Held-out runs

The first held-out run was made before any change based on it. It is stored unchanged in
`benchmarks/results/heldout-first-run.md`, and it is the only one on unseen data.

That run exposed three general bugs, which were then fixed with regression tests:

- H-PII-6: an address match continued past the postcode.
- H-PII-8: phone numbers written in pairs were not found.
- H-BSEC-3: a question about prompt leaks was treated as an attack.

Later runs show the current state, but they are no longer a fair test of unseen attacks. Short
harmless requests were also added to the training text after a false alarm seen in the dashboard.

## Run it

```powershell
uv run python benchmarks/run.py dev
uv run python benchmarks/run.py heldout
```

Each run takes several minutes and writes a table and the full data to `benchmarks/results`. The
Evaluation page of the dashboard runs the same cases.
