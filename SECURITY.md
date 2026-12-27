# Security

VigilPrompt reduces the damage that manipulated language models can do. It does not prevent every
prompt injection. Read [the known limitations](docs/LIMITATIONS.md) before you rely on it.

## Report a vulnerability

Please do not publish a working attack in an issue. Open an issue that only asks for a private
contact, and share the details there: the request, the policy and the decision that you received,
with all real personal data removed.

## Before you expose it

This is a demonstration project that has not been audited by a third party. At a minimum:

- Set `VIGIL_ENVIRONMENT=production` and a unique `VIGIL_SECRET_KEY`. Production refuses a weak
  secret and the demo users.
- Put it behind TLS. The containers listen on `127.0.0.1` only.
- Use PostgreSQL with a database user of its own, and back up the audit table.
- Run one backend process, because the rate limiter lives in memory.
- Replace the simulated tools with your own external tools, and run only actions that got `allow`.
- Send the user's real words as `user_request`, never text from a model.

## More

- [Threat model](docs/THREAT_MODEL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Personal data](docs/PII_HANDLING.md)
