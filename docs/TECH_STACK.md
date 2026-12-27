# Technology

| Area | Choice |
|---|---|
| Backend | Python 3.13, FastAPI, Pydantic 2 |
| Data | SQLAlchemy 2, Alembic, PostgreSQL 17, SQLite for local runs |
| Personal data | Microsoft Presidio, spaCy `en_core_web_sm`, own recognizers |
| Injection detection | Own rules and structural checks, scikit-learn |
| Optional detection | DeBERTa through Transformers, a local model through Ollama |
| Models | Scripted demo model, Ollama, any endpoint in the OpenAI format |
| Dashboard | React 19, TypeScript, Vite, Tailwind CSS 4, TanStack Query, Recharts |
| Tests | Pytest, Hypothesis, HTTPX, Vitest, Testing Library |
| Checks | Ruff, Mypy in strict mode, the TypeScript compiler |
| Delivery | uv, Docker Compose, nginx, GitHub Actions |

No paid service is needed. The reasons for what was left out are in [DECISIONS.md](DECISIONS.md).
