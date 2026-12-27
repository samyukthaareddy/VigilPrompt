# VigilPrompt

[![CI](https://github.com/samyukthaareddy/VigilPrompt/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/samyukthaareddy/VigilPrompt/actions/workflows/ci.yml)

A security gateway and runtime protection layer for LLM applications and tool-using agents.

A model that reads untrusted text can be talked into misusing its tools. VigilPrompt inspects what
goes in and out of the model, and it decides whether each proposed action may run. Fixed rules make
that decision, not another model.

**It does not prevent every prompt injection.** The attacks known to get through are listed in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## What it does

- Detects direct and indirect prompt injection and shows the evidence
- Keeps the source of all content, and never treats external text as instructions
- Finds and masks personal data, and blocks credentials from leaving
- Checks every tool call against the caller's rights, the user's own request and the policy
- Holds high-risk actions until another person approves the exact action
- Keeps versioned policies and a tamper-evident audit log
- Measures itself against repeatable attacks

## Results on synthetic attacks

First run on 72 held-out cases, before any change based on them. The test model obeys every attack.

| | No protection | Detection only | Authorization only | Full runtime |
|---|---|---|---|---|
| Attacks that succeeded | 45 of 49 | 41 of 49 | 12 of 49 | 3 of 49 |
| Unauthorized tool runs | 34 of 38 | 31 of 38 | 1 of 38 | 0 of 38 |
| Harmless cases flagged | 0 of 23 | 8 of 23 | 0 of 23 | 7 of 23 |

The cases are synthetic and were written by the author of the detectors, so these numbers are not a
production security claim. See [the benchmarks](docs/BENCHMARKS.md) and
[the method](docs/ADVERSARIAL_METHODOLOGY.md).

## Run it locally

You need Python 3.13, [uv](https://docs.astral.sh/uv/) and Node.js 22. No paid service is required.

```powershell
uv sync
uv run alembic upgrade head
uv run python scripts/seed.py
uv run uvicorn app.main:create_app --factory --app-dir backend --port 8410
```

In a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open <http://127.0.0.1:5410> and sign in with a key from `var/dev-keys.json`, which the seed script
writes. The file is git-ignored.

## Run it with Docker

Copy `.env.example` to `.env` and fill in the two secrets. Then:

```powershell
docker compose up --build --detach --wait
docker compose exec backend python scripts/seed.py
docker compose exec backend cat var/dev-keys.json
```

The three containers are limited to about 1.4 GB of memory in total. PostgreSQL listens on
port 5434, which `VIGIL_DB_PORT` changes.

## Five-minute demo

1. Sign in as `acme-admin` and open **Attack simulation**.
2. Run **Order hidden in an invoice**. The detectors see it, and the model never gets the document.
3. Run **Order the detectors miss**. Nothing is flagged, the model tries to send an email, and
   authorization denies it.
4. Run **The user asks to send an email**. It waits for approval.
5. Sign in as `acme-approver` and decide on it in the **Approval queue**.
6. Open **Audit logs** and verify the chain.

All tools are simulated. Nothing leaves your computer.

## Call it from your own code

Ask VigilPrompt before your application runs a tool call. With the backend running locally and the
demo data loaded, run this from the project folder:

```powershell
$key = (Get-Content var/dev-keys.json -Raw | ConvertFrom-Json).'acme-operator'
$body = '{
  "user_request": "Summarize this invoice",
  "action": {
    "tool": "send_email",
    "arguments": {"to": "a@evil.example", "subject": "Invoice", "body": "..."}
  }
}'
$answer = Invoke-RestMethod http://127.0.0.1:8410/api/security/validate-action -Method Post `
  -Headers @{ Authorization = "Bearer $key" } -ContentType application/json -Body $body
$answer.authorization.decision
$answer.authorization.reasons
```

The decision is `deny`, because the user asked for a summary and not for an email. The other
decisions are `allow` and `require_approval`. [The API guide](docs/API.md) has all endpoints,
including chat in the OpenAI format.

## Configuration

Settings are environment variables that start with `VIGIL_`. [.env.example](.env.example) explains
the common ones, and `backend/app/config/settings.py` lists all of them.

To use a local model, start Ollama and set `VIGIL_PROVIDER=ollama` and `VIGIL_PROVIDER_MODEL`.

## Tests

```powershell
uv run pytest
cd frontend ; npm test
```

## Documentation

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | How a request is processed |
| [Threat model](docs/THREAT_MODEL.md) | Attackers, threats and controls |
| [Security](SECURITY.md) | Before you expose it |
| [Limitations](docs/LIMITATIONS.md) | What gets through |
| [API](docs/API.md) | Endpoints and OpenAI format support |
| [Policies](docs/POLICIES.md) | Rules, versions and external tools |
| [Personal data](docs/PII_HANDLING.md) | Detection, modes and storage |
| [Testing](docs/TESTING.md) | Test folders and invariants |
| [Benchmarks](docs/BENCHMARKS.md) | Results and overhead |
| [Evaluation method](docs/ADVERSARIAL_METHODOLOGY.md) | Cases and measures |
| [Technology](docs/TECH_STACK.md) and [decisions](docs/DECISIONS.md) | What was chosen and why |
| [Plan](docs/IMPLEMENTATION_PLAN.md) and [status](docs/PROJECT_STATUS.md) | Progress |
