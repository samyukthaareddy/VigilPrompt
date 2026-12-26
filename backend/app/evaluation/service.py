"""Runs evaluations for the dashboard. They use isolated in-memory data, never tenant data."""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select

from app.config.settings import Settings
from app.core.errors import Conflict, NotFound
from app.core.types import Principal
from app.database.session import Database
from app.evaluation.cases import Split, load_cases
from app.evaluation.failures import run_failures
from app.evaluation.harness import Lab, evaluate
from app.injection.advanced import SuspicionScorer
from app.models.tables import EvaluationRun
from app.pii.engine import NerLayer


class EvaluationService:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        scorers: Sequence[SuspicionScorer],
        ner: NerLayer | None,
    ) -> None:
        self._db = db
        self._parts = (settings, scorers, ner)
        self._lab: Lab | None = None
        self._busy = threading.Lock()

    def run(self, principal: Principal, split: Split, configurations: Sequence[str]) -> str:
        """Run the split and return the id of the stored result. One run at a time."""
        if not self._busy.acquire(blocking=False):
            raise Conflict("An evaluation is already running")
        try:
            self._lab = self._lab or Lab(*self._parts)
            summaries, results = evaluate(self._lab, load_cases(split), configurations)
            failures = run_failures(self._lab)
        finally:
            self._busy.release()
        row = EvaluationRun(
            tenant_id=principal.tenant_id,
            created_by=principal.user_id,
            split=split,
            summary={
                "configurations": [item.model_dump(mode="json") for item in summaries],
                "failures": [item.model_dump(mode="json") for item in failures],
            },
            cases=[item.model_dump(mode="json") for item in results],
        )
        with self._db.session() as session:
            session.add(row)
            session.flush()
            return row.id

    def list_runs(self, tenant_id: str) -> list[EvaluationRun]:
        query = select(EvaluationRun).where(EvaluationRun.tenant_id == tenant_id)
        with self._db.session() as session:
            return list(
                session.scalars(query.order_by(EvaluationRun.created_at.desc()).limit(20)).all()
            )

    def get(self, tenant_id: str, run_id: str) -> dict[str, Any]:
        with self._db.session() as session:
            row = session.scalar(
                select(EvaluationRun).where(
                    EvaluationRun.id == run_id, EvaluationRun.tenant_id == tenant_id
                )
            )
        if row is None:
            raise NotFound("Evaluation run not found")
        return {
            "id": row.id,
            "split": row.split,
            "created_by": row.created_by,
            "created_at": row.created_at,
            **row.summary,
            "cases": row.cases,
        }
