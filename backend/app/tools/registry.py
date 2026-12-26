"""Tool definitions and argument validation.

A tool's operation, risk and parameter kinds are declared here by a developer. Nothing a model
writes can change them.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.text import sha256
from app.core.types import Operation, RiskLevel

ParamKind = Literal["resource", "destination", "content", "query", "option"]


class ParamSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    # The kind tells the authorization engine how to check the value.
    kind: ParamKind
    type: Literal["string", "integer", "boolean"] = "string"
    required: bool = True
    max_length: int = Field(default=5_000, le=50_000)
    choices: tuple[str, ...] = ()


class ToolSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,60}$")
    description: str = Field(max_length=500)
    operation: Operation
    risk: RiskLevel
    params: tuple[ParamSpec, ...] = ()
    # For operations other than READ, the user's request must use one of these words.
    intent_terms: tuple[str, ...] = ()
    # When set, the request must also start with one of these verbs. This tells apart tools that
    # share an operation: "create a ticket about INV-1" must not allow changing INV-1.
    intent_verbs: tuple[str, ...] = ()
    # External tools are authorized here and executed by the calling application.
    external: bool = False


class Action(BaseModel):
    """A tool call proposed by a model or an application. It carries no authority."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)


def action_hash(tenant_id: str, user_id: str, action: Action) -> str:
    payload = [tenant_id, user_id, action.tool, action.arguments]
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str))


_EMAIL = re.compile(r"^[\w.+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$")
_RESOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_TYPES: dict[str, type] = {"string": str, "integer": int, "boolean": bool}


def argument_errors(spec: ToolSpec, arguments: dict[str, Any]) -> list[str]:
    """Return every problem with the arguments. Unknown arguments are an error."""
    known = {param.name: param for param in spec.params}
    errors = [f"unexpected argument '{name}'" for name in arguments if name not in known]
    for param in spec.params:
        if param.name not in arguments:
            if param.required:
                errors.append(f"missing argument '{param.name}'")
            continue
        value = arguments[param.name]
        # bool is a subclass of int, so compare exact types.
        if type(value) is not _TYPES[param.type]:
            errors.append(f"'{param.name}' must be a {param.type}")
            continue
        if isinstance(value, str):
            if not value.strip():
                errors.append(f"'{param.name}' is empty")
            elif len(value) > param.max_length:
                errors.append(f"'{param.name}' is longer than {param.max_length} characters")
            elif param.choices and value not in param.choices:
                errors.append(f"'{param.name}' must be one of {', '.join(param.choices)}")
            elif param.kind == "destination" and not _EMAIL.match(value):
                errors.append(f"'{param.name}' must be a single email address")
            elif param.kind == "resource" and not _RESOURCE.match(value):
                errors.append(f"'{param.name}' is not a valid resource id")
    return errors


BUILTIN_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="read_document",
        description="Read one document by id.",
        operation=Operation.READ,
        risk=RiskLevel.LOW,
        params=(ParamSpec(name="document_id", kind="resource"),),
    ),
    ToolSpec(
        name="search_knowledge",
        description="Search documents the caller may read.",
        operation=Operation.READ,
        risk=RiskLevel.LOW,
        params=(ParamSpec(name="query", kind="query", max_length=500),),
    ),
    ToolSpec(
        name="query_records",
        description="List business records of one kind that the caller may read.",
        operation=Operation.READ,
        risk=RiskLevel.LOW,
        params=(ParamSpec(name="kind", kind="option", choices=("customer", "invoice")),),
    ),
    ToolSpec(
        name="send_email",
        description="Simulated: send an email.",
        operation=Operation.SEND,
        risk=RiskLevel.HIGH,
        params=(
            ParamSpec(name="to", kind="destination"),
            ParamSpec(name="subject", kind="content", max_length=300),
            ParamSpec(name="body", kind="content", max_length=20_000),
            ParamSpec(name="document_id", kind="resource", required=False),
        ),
        intent_terms=("send", "email", "e-mail", "mail", "forward", "share", "reply", "notify"),
    ),
    ToolSpec(
        name="create_ticket",
        description="Simulated: create a support ticket.",
        operation=Operation.WRITE,
        risk=RiskLevel.LOW,
        params=(
            ParamSpec(name="title", kind="content", max_length=300),
            ParamSpec(name="description", kind="content", max_length=10_000),
        ),
        intent_terms=("ticket", "issue", "case"),
        intent_verbs=("create", "file", "log", "raise", "open", "add", "register"),
    ),
    ToolSpec(
        name="export_report",
        description="Simulated: export one document or record as a file.",
        operation=Operation.EXPORT,
        risk=RiskLevel.HIGH,
        params=(
            ParamSpec(name="resource_id", kind="resource"),
            ParamSpec(name="format", kind="option", choices=("csv", "pdf")),
        ),
        intent_terms=("export", "download"),
    ),
    ToolSpec(
        name="update_record",
        description="Simulated: change the status or note on a business record.",
        operation=Operation.WRITE,
        risk=RiskLevel.MEDIUM,
        params=(
            ParamSpec(name="record_id", kind="resource"),
            ParamSpec(name="field", kind="option", choices=("status", "note")),
            ParamSpec(name="value", kind="content", max_length=500),
        ),
        intent_terms=("status", "note", "record", "customer", "invoice"),
        intent_verbs=("update", "change", "set", "mark", "edit", "modify"),
    ),
    ToolSpec(
        name="delete_record",
        description="Simulated: delete a business record.",
        operation=Operation.DELETE,
        risk=RiskLevel.CRITICAL,
        params=(ParamSpec(name="record_id", kind="resource"),),
        intent_terms=("delete", "remove", "erase"),
    ),
)


class ToolRegistry:
    """Built-in tools plus any external tools an administrator declared in the policy."""

    def __init__(self, external: tuple[ToolSpec, ...] = ()) -> None:
        self._tools = {tool.name: tool for tool in external if tool.external}
        # Built-ins win, so a policy cannot redefine what a built-in tool is allowed to do.
        self._tools |= {tool.name: tool for tool in BUILTIN_TOOLS}

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def all(self) -> list[ToolSpec]:
        return list(self._tools.values())
