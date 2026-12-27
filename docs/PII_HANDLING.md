# Handling personal data

## What is detected

| Type | Method |
|---|---|
| Email, IP address | Pattern and validation |
| Payment card | Pattern and Luhn checksum |
| Bank account, government ID | Pattern, checksum where one exists, and nearby words |
| Phone, address, date of birth | Pattern and nearby words |
| Name | Presidio with the small English spaCy model |
| Your own types | Patterns in the policy, limited to forms that cannot run for a very long time |

Credentials such as API keys, tokens, passwords, private keys and connection strings are handled by
the data loss rules, not by these settings.

## Protection modes

| Mode | Result for `Contact John at john@example.com` |
|---|---|
| `detect` | Text unchanged, finding recorded |
| `mask` | `Contact [PERSON] at [EMAIL]` |
| `redact` | `Contact [REDACTED] at [REDACTED]` |
| `tokenize` | Each value becomes a stable token such as `<EMAIL:1a2b...>` |
| `block` | The text is not passed on |

By default, email addresses, names, phone numbers, addresses and IP addresses reach the model,
because requests such as "email this to ana@example.com" need them. They are masked in replies.

## Reversible tokens

These need two things: `VIGIL_VAULT_KEY` on the server and `reversible_tokens` in the policy. Values
are stored encrypted and expire, after 24 hours by default. Only an administrator can reveal them,
must give a reason, and leaves an audit record.

## What is stored

- Events and audit records hold masked text only.
- Application logs hold methods, paths, status codes and times. They never hold content.
- Events are deleted after 30 days (`VIGIL_EVENT_RETENTION_DAYS`).
- API keys are stored as keyed hashes.

Masking can only hide what was detected. A name that the detector misses is stored as it was written.

## Measured quality

The sample is 40 hand-written sentences in `datasets/pii/samples.jsonl`, some of them made to be
difficult. The current numbers are in the tables of [the development results](../benchmarks/results/dev.md).

Structured values were all found: email, card, bank account, date of birth, government ID and IP
address. The errors are in the other types:

- **Names** are the weak spot. Four of nine were missed, all lower-case or non-English, and six were
  invented, such as "Kafka" and "Grafana".
- **Addresses and phone numbers** in local formats without an English hint are missed.

Do not rely on name detection where missing a name would be serious. Block the flow instead.
