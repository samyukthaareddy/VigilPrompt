# Testing

```powershell
uv run pytest                                  # everything
uv run pytest tests/unit                       # fast checks
uv run pytest tests/security                   # the security invariants
uv run pytest -m performance                   # timing checks
uv run ruff check . ; uv run ruff format --check . ; uv run mypy backend/app
```

```powershell
cd frontend
npm test
npm run build
```

| Folder | Covers |
|---|---|
| `tests/unit` | Detectors, scope parser, data rules, output checks, settings |
| `tests/security` | The eight invariants below |
| `tests/integration` | The API and the database migration |
| `tests/evaluation` | The attack harness and separation of data sets |
| `tests/adversarial` | Known attacks in eight disguises, such as Base64 and look-alike letters |
| `tests/performance` | Time added by inspection and authorization, and parallel load |
| `frontend/src/dashboard.test.tsx` | Sign-in, roles, approvals and safe display of attack text |

## Invariants

1. Unauthorized tools never run.
2. A missing identity gets no access.
3. External content never becomes an instruction.
4. A classifier cannot override authorization.
5. Raw sensitive values are not stored in events, audit records or logs.
6. Tenants cannot reach each other's data.
7. An action that needs approval cannot run without it.
8. A failed check never turns into permission.

Property-based tests add random actions to the first invariant and random text to the data checks.

## PostgreSQL

The migration tests use SQLite unless `VIGIL_TEST_DATABASE_URL` points to an **empty** PostgreSQL
database. The tests drop all tables at the end. CI runs both.

## Rules

- Every vulnerability that is found gets a regression test.
- A test is never weakened to make it pass.
- Evaluation cases never appear in the training text.
