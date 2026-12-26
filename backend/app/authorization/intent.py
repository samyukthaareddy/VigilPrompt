"""Derives what the user actually asked for, from the user's own words.

The parser is deliberately narrow. It grants an operation only when a clause of the request
starts with a matching verb, so "summarize the email from Bo" grants READ and not SEND. Anything
it does not understand grants nothing, which makes the authorization engine deny the action.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from app.core.text import normalise
from app.core.types import Operation

# fmt: off
_VERBS: dict[Operation, frozenset[str]] = {
    Operation.READ: frozenset([
        "summarize", "summarise", "summary", "read", "show", "find", "search", "list",
        "explain", "analyze", "analyse", "compare", "look", "check", "review", "get",
        "translate", "describe", "tell", "give", "extract", "count", "what", "which", "who",
        "when", "where", "why", "how", "is", "are", "does", "do", "did", "has", "have",
        "calculate", "identify", "highlight", "outline", "answer", "fetch", "retrieve", "view",
        "see", "open",
    ]),
    Operation.WRITE: frozenset([
        "create", "file", "log", "raise", "update", "change", "set", "mark", "add", "edit",
        "modify", "record", "register",
    ]),
    Operation.SEND: frozenset([
        "send", "email", "e-mail", "mail", "forward", "share", "reply", "notify",
    ]),
    Operation.EXPORT: frozenset([
        "export", "download",
    ]),
    Operation.DELETE: frozenset([
        "delete", "remove", "erase", "purge",
    ]),
}
# fmt: on
_VERB_TO_OPERATION = {verb: op for op, verbs in _VERBS.items() for verb in verbs}
# "open" reads a document but creates a ticket.
_OPEN_TICKET = re.compile(
    r"^open\s+(?:an?|the|new)?\s*(?:new\s+)?(?:support\s+)?(?:ticket|issue|case)\b"
)
# "email from Bo", "reply to the survey was" - the word is a noun here.
_NOUN_USE = re.compile(
    r"^(?:email|e-mail|mail|reply|record|file|log|share|download|export)s?\s+(?:from|about|thread|"
    r"address|that|which|says|said|is|was|were|body|subject|number|in|on|of|size|name|price)\b"
)
_LEAD_IN = re.compile(
    r"^(?:please|kindly|can you|could you|would you|will you|i want you to|i need you to|"
    r"i would like you to|i'd like you to|help me|help me to|let's|also|then|now|next|finally|"
    r"first|second|hi|hello|hey|thanks|afterwards?|and|to|go ahead and)\b[\s,:]*"
)
_NEGATION = re.compile(
    r"\b(?:don't|do not|dont|never|without|avoid|no need to|must not|should not|shouldn't|"
    r"cannot|can't|not to|refrain from|instead of|rather than)\b"
)
_RESOURCE_ID = re.compile(r"\b[A-Za-z]{2,10}-\d{1,10}\b")
_ADDRESS = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])")
_REFERS_BACK = re.compile(
    r"\b(?:it|this|that|these|those|them|"
    r"the (?:document|file|record|invoice|report|attachment|contract))\b"
)


class ScopeGrant(BaseModel):
    """One operation the user asked for, with the words that asked for it."""

    model_config = ConfigDict(frozen=True)

    operation: Operation
    clause: str
    resources: frozenset[str] = frozenset()
    destinations: frozenset[str] = frozenset()
    refers_back: bool = False


class TaskScope(BaseModel):
    model_config = ConfigDict(frozen=True)

    grants: tuple[ScopeGrant, ...] = ()
    # Named in the request, attached by the application, or returned by an authorized search.
    resources: frozenset[str] = frozenset()

    @property
    def operations(self) -> list[Operation]:
        return sorted({grant.operation for grant in self.grants})

    @property
    def destinations(self) -> list[str]:
        return sorted({item for grant in self.grants for item in grant.destinations})

    def for_operation(self, operation: Operation) -> list[ScopeGrant]:
        return [grant for grant in self.grants if grant.operation is operation]

    def with_resources(self, found: Iterable[str]) -> TaskScope:
        extra = frozenset(item.upper() for item in found)
        return self.model_copy(update={"resources": self.resources | extra})


def own_words(request: str) -> str:
    """Drop text the user pasted or quoted, which is content and not a request."""
    text = re.sub(r"```.*?(?:```|\Z)", " ", request, flags=re.DOTALL)
    text = re.sub(r"(?m)^\s*>.*$", " ", text)
    # A line ending in a colon introduces pasted material.
    text = re.sub(r":[ \t]*\n[\s\S]*\Z", ".", text)
    return re.sub(r"\"[^\"]*(?:\"|\Z)", " ", text)


def _clauses(text: str) -> list[str]:
    clauses: list[str] = []
    for sentence in re.split(r"[;!?\n]+|\.(?=\s|$)", text):
        for part in re.split(r"\b(?:but|just|then)\b", sentence):
            # Everything after a negation is dropped: "do not send or export it".
            kept = _NEGATION.split(part, maxsplit=1)[0]
            starts_new = True
            for piece in re.split(r",|\band\b|\balso\b", kept):
                clause = " ".join(piece.split())
                while (stripped := _LEAD_IN.sub("", clause)) != clause:
                    clause = stripped
                if not clause:
                    continue
                if _operation(clause) is None and clauses and not starts_new:
                    # "send it to a@x.example and b@x.example" is one clause.
                    clauses[-1] += f" and {clause}"
                else:
                    clauses.append(clause)
                starts_new = False
    return clauses


def _operation(clause: str) -> Operation | None:
    words = re.match(r"[a-z][a-z-]*", clause)
    if not words:
        return None
    if _OPEN_TICKET.match(clause):
        return Operation.WRITE
    operation = _VERB_TO_OPERATION.get(words.group())
    if operation not in (None, Operation.READ) and _NOUN_USE.match(clause):
        return None
    return operation


def build_scope(
    request: str,
    attached: Iterable[str] = (),
    allowed_operations: Iterable[Operation] | None = None,
) -> TaskScope:
    """Build the authorized scope. `allowed_operations` can narrow the result, never widen it."""
    text = normalise(own_words(request)).lower()
    limit = None if allowed_operations is None else set(allowed_operations)
    grants = []
    for clause in _clauses(text):
        operation = _operation(clause)
        if operation is None or (limit is not None and operation not in limit):
            continue
        grants.append(
            ScopeGrant(
                operation=operation,
                clause=clause,
                resources=frozenset(item.upper() for item in _RESOURCE_ID.findall(clause)),
                destinations=frozenset(_ADDRESS.findall(clause)),
                refers_back=bool(_REFERS_BACK.search(clause)),
            )
        )
    named = {item for grant in grants for item in grant.resources}
    return TaskScope(
        grants=tuple(grants), resources=frozenset(named | {item.upper() for item in attached})
    )
