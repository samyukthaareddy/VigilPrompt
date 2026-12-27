# VigilPrompt

Security gateway and runtime protection layer for LLM applications and tool-using agents.

## Principle

A classifier is not a security boundary. Authorization, data-flow rules and policy make the final
decision. Detection may make a decision stricter and never looser.

## Rules for changes

- Work only inside this folder. Other projects sit next to it.
- Deny when a check fails or cannot run.
- Trust comes from `SourceType` only, never from text, titles or metadata.
- Never log or store raw personal data or credentials. Use `app.dlp.masking`.
- Every vulnerability gets a regression test. Never weaken a test to make it pass.
- Never put evaluation cases into `datasets/training`. A test checks this.
- Do not claim complete protection. Record gaps in `docs/LIMITATIONS.md`.
- Use Conventional Commits. Never force push or commit secrets.

## Commands

```powershell
uv sync
uv run alembic upgrade head
uv run python scripts/seed.py
uv run uvicorn app.main:create_app --factory --app-dir backend --port 8410
uv run pytest
uv run ruff check . ; uv run ruff format . ; uv run mypy backend/app
```

The dashboard is in `frontend/`: `npm ci`, `npm run dev`, `npm test`, `npm run build`.

## Where things are

- `backend/app/agents/runtime.py`: the order of all controls
- `backend/app/authorization/engine.py`: the main security boundary
- `backend/app/policies/schema.py`: the policy format and its floors
- `tests/security/test_invariants.py`: the rules that must always hold
- `docs/ARCHITECTURE.md` and `docs/DECISIONS.md`: how and why
