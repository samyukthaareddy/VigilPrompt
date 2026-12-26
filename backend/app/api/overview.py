"""Dashboard totals, counted from stored events. Nothing here is estimated."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select

from app.api.schemas import Overview
from app.database.session import Database
from app.models.tables import Approval, SecurityEvent, now

MAX_EVENTS = 20_000


def build_overview(db: Database, tenant_id: str, hours: int) -> Overview:
    end = now()
    start = end - timedelta(hours=hours)
    columns = (
        SecurityEvent.created_at,
        SecurityEvent.event_type,
        SecurityEvent.source,
        SecurityEvent.risk,
        SecurityEvent.enforcement,
        SecurityEvent.categories,
        SecurityEvent.detail,
        SecurityEvent.review,
    )
    with db.session() as session:
        rows = session.execute(
            select(*columns)
            .where(SecurityEvent.tenant_id == tenant_id, SecurityEvent.created_at >= start)
            .order_by(SecurityEvent.created_at.desc())
            .limit(MAX_EVENTS + 1)
        ).all()
        pending = session.scalar(
            select(func.count())
            .select_from(Approval)
            .where(
                Approval.tenant_id == tenant_id,
                Approval.status == "pending",
                Approval.expires_at > end,
            )
        )
    truncated = len(rows) > MAX_EVENTS
    rows = rows[:MAX_EVENTS]
    injection: Counter[str] = Counter()
    entities: Counter[str] = Counter()
    checks: Counter[str] = Counter()
    # At most 48 points, so a long window stays readable.
    step = max(1, hours // 48 + (hours % 48 > 0))
    count = -(-hours // step)
    buckets = [Counter[str]() for _ in range(count)]
    for row in rows:
        if row.event_type == "authorization":
            checks.update(row.categories)
        else:
            found = row.detail.get("entities", [])
            entities.update(found)
            if row.event_type == "inspection":
                injection.update(item for item in row.categories if item not in found)
        index = min(int((row.created_at - start).total_seconds() // (3600 * step)), count - 1)
        buckets[max(index, 0)][row.enforcement] += 1
    return Overview(
        hours=hours,
        events=len(rows),
        truncated=truncated,
        by_enforcement=Counter(row.enforcement for row in rows),
        by_risk=Counter(row.risk for row in rows),
        by_type=Counter(row.event_type for row in rows),
        by_source=Counter(row.source for row in rows if row.source),
        injection_categories=injection,
        entities=entities,
        failed_checks=checks,
        reviews=Counter(row.review for row in rows if row.review),
        timeline=[
            {"start": (start + timedelta(hours=step * i)).isoformat(), "counts": dict(bucket)}
            for i, bucket in enumerate(buckets)
        ],
        pending_approvals=pending or 0,
    )
