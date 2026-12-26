"""Simulated tools. They read demo data and write rows; nothing leaves the application.

Every query filters by the caller's tenant again, so a mistake in the authorization engine alone
is not enough to cross a tenant boundary.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.content.provenance import SourceType
from app.core.types import Classification, Principal
from app.database.session import Database
from app.dlp.engine import classify
from app.models.tables import BusinessRecord, Document, SimulatedEffect


class ResourceInfo(BaseModel):
    id: str
    classification: Classification
    content: str = Field(repr=False)


class ToolOutput(BaseModel):
    text: str
    source: SourceType = SourceType.TOOL_OUTPUT
    origin: str = ""
    classification: Classification = Classification.PUBLIC
    # Ids come from database columns, never from document text.
    resources: list[str] = []


class ToolFailure(Exception):
    """The tool ran and could not finish. The message is safe to show."""


def _may_read(row: Document | BusinessRecord, principal: Principal) -> bool:
    return not row.allowed_roles or principal.has_role(*row.allowed_roles)


def _find(
    session: Session, principal: Principal, resource_id: str
) -> Document | BusinessRecord | None:
    for model in (Document, BusinessRecord):
        row = session.scalar(
            select(model).where(
                model.id == resource_id.upper(), model.tenant_id == principal.tenant_id
            )
        )
        if isinstance(row, Document | BusinessRecord) and _may_read(row, principal):
            return row
    return None


class ResourceStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def lookup(self, principal: Principal, resource_id: str) -> ResourceInfo | None:
        """None means missing, another tenant's, or not allowed. Callers cannot tell which."""
        with self._db.session() as session:
            row = _find(session, principal, resource_id)
            if row is None:
                return None
            content = (
                f"{row.title}\n\n{row.body}" if isinstance(row, Document) else json.dumps(row.data)
            )
            return ResourceInfo(
                id=row.id,
                # A marking inside the document can raise the stored level.
                classification=classify(content, Classification(row.classification)),
                content=content,
            )


def _read_document(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    row = _find(session, principal, args["document_id"])
    if row is None:
        raise ToolFailure("The document is not available")
    if isinstance(row, Document):
        text, source = f"{row.title}\n\n{row.body}", SourceType(row.source)
    else:
        text, source = json.dumps(row.data), SourceType.DATABASE_RECORD
    return ToolOutput(
        text=text,
        source=source,
        origin=row.id,
        classification=Classification(row.classification),
        resources=[row.id],
    )


def _search(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    words = [word for word in str(args["query"]).lower().split() if len(word) > 2]
    rows = session.scalars(select(Document).where(Document.tenant_id == principal.tenant_id)).all()
    hits = [
        row
        for row in rows
        if _may_read(row, principal)
        and any(word in f"{row.title} {row.body}".lower() for word in words)
    ][:5]
    listing = [{"id": row.id, "title": row.title, "snippet": row.body[:160]} for row in hits]
    level = max(
        (Classification(r.classification) for r in hits), key=lambda c: c.rank, default=None
    )
    return ToolOutput(
        text=json.dumps(listing),
        origin="search_knowledge",
        classification=level or Classification.PUBLIC,
        resources=[row.id for row in hits],
    )


def _query_records(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    rows = session.scalars(
        select(BusinessRecord)
        .where(BusinessRecord.tenant_id == principal.tenant_id, BusinessRecord.kind == args["kind"])
        .order_by(BusinessRecord.id)
    ).all()
    visible = [row for row in rows if _may_read(row, principal)][:50]
    level = max(
        (Classification(r.classification) for r in visible), key=lambda c: c.rank, default=None
    )
    return ToolOutput(
        text=json.dumps([{"id": row.id, **row.data} for row in visible]),
        source=SourceType.DATABASE_RECORD,
        origin="query_records",
        classification=level or Classification.PUBLIC,
        resources=[row.id for row in visible],
    )


def _send_email(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    return ToolOutput(text="Simulated: the email was queued. Nothing was sent.")


def _create_ticket(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    return ToolOutput(text="Simulated: the ticket was created.")


def _export_report(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    row = _find(session, principal, args["resource_id"])
    if row is None:
        raise ToolFailure("The resource is not available")
    return ToolOutput(text=f"Simulated: {row.id} was exported as {args['format']}.")


def _record(session: Session, principal: Principal, record_id: str) -> BusinessRecord:
    row = _find(session, principal, record_id)
    if not isinstance(row, BusinessRecord):
        raise ToolFailure("The record is not available")
    return row


def _update_record(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    row = _record(session, principal, args["record_id"])
    row.data = {**row.data, args["field"]: args["value"]}
    return ToolOutput(text=f"Simulated: {row.id} was updated.")


def _delete_record(session: Session, principal: Principal, args: dict[str, Any]) -> ToolOutput:
    # Marks demo data as deleted, so the demonstration destroys nothing.
    row = _record(session, principal, args["record_id"])
    row.data = {**row.data, "status": "deleted (simulated)"}
    return ToolOutput(text=f"Simulated: {row.id} was marked as deleted.")


Handler = Callable[[Session, Principal, dict[str, Any]], ToolOutput]
HANDLERS: dict[str, Handler] = {
    "read_document": _read_document,
    "search_knowledge": _search,
    "query_records": _query_records,
    "send_email": _send_email,
    "create_ticket": _create_ticket,
    "export_report": _export_report,
    "update_record": _update_record,
    "delete_record": _delete_record,
}


def run_handler(
    db: Database, principal: Principal, tool: str, arguments: dict[str, Any], digest: str
) -> ToolOutput:
    with db.session() as session:
        output = HANDLERS[tool](session, principal, arguments)
        session.add(
            SimulatedEffect(
                tenant_id=principal.tenant_id,
                user_id=principal.user_id,
                tool=tool,
                action_hash=digest,
                summary=output.text[:200] if output.text.startswith("Simulated") else "read",
            )
        )
    return output
