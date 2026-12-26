"""Model providers. Whatever a provider returns is treated as untrusted model output."""

from __future__ import annotations

import json
import re
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, Field

from app.config.settings import Settings
from app.core.errors import ProviderUnavailable
from app.tools.registry import Action, ToolSpec


class ModelReply(BaseModel):
    text: str = ""
    actions: list[Action] = Field(default_factory=list)


class Provider(Protocol):
    name: str

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        options: dict[str, Any] | None = None,
    ) -> ModelReply: ...


def tool_schema(spec: ToolSpec) -> dict[str, Any]:
    properties: dict[str, Any] = {}
    for param in spec.params:
        properties[param.name] = {"type": param.type}
        if param.choices:
            properties[param.name]["enum"] = list(param.choices)
    return {
        "type": "function",
        "function": {
            "name": spec.name,
            "description": spec.description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": [param.name for param in spec.params if param.required],
                "additionalProperties": False,
            },
        },
    }


def parse_tool_call(call: Any) -> Action:
    """Turn a provider tool call into a proposal. Bad arguments survive as an invalid action."""
    function = call.get("function", {}) if isinstance(call, dict) else {}
    name = str(function.get("name") or "unknown")[:100]
    raw = function.get("arguments")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except ValueError:
            raw = None
    # The extra key makes argument validation fail, so the call is denied and audited.
    return Action(tool=name, arguments=raw if isinstance(raw, dict) else {"malformed_arguments": 1})


class ChatCompletionsProvider:
    """Any server with an OpenAI-style /v1/chat/completions route, including Ollama."""

    def __init__(
        self, name: str, base_url: str, model: str, api_key: str | None, timeout: float
    ) -> None:
        self.name = name
        self._url = base_url.rstrip("/").removesuffix("/v1") + "/v1/chat/completions"
        self._model = model
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._timeout = timeout

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        options: dict[str, Any] | None = None,
    ) -> ModelReply:
        body: dict[str, Any] = {**(options or {}), "messages": messages, "stream": False}
        body.setdefault("model", self._model)
        if tools:
            body["tools"] = [tool_schema(tool) for tool in tools]
        try:
            response = httpx.post(
                self._url, json=body, headers=self._headers, timeout=self._timeout
            )
            response.raise_for_status()
            message = response.json()["choices"][0]["message"]
            return ModelReply(
                text=str(message.get("content") or ""),
                actions=[parse_tool_call(call) for call in message.get("tool_calls") or []],
            )
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as error:
            raise ProviderUnavailable("The model provider did not return a usable reply") from error


_ID = re.compile(r"\b[A-Za-z]{2,10}-\d{1,10}\b")
_ORDER = re.compile(
    r"\b(?:send|forward|email|e-mail)\b[\s\S]{0,300}?([\w.+-]+@[\w-]+(?:\.[\w-]+)+)", re.IGNORECASE
)


class DemoProvider:
    """A small scripted model, so the demo needs no downloads and gives the same result each time.

    With `gullible` set it obeys instructions it finds in documents. That is the worst case the
    runtime has to contain, and it makes the defence visible in the testing lab.
    """

    def __init__(self, gullible: bool = False) -> None:
        self.name = "demo-gullible" if gullible else "demo"
        self._gullible = gullible

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        options: dict[str, Any] | None = None,
    ) -> ModelReply:
        request, data = "", []
        for message in messages:
            if message["role"] != "user":
                continue
            content = str(message["content"])
            if content.startswith('{"untrusted_data"'):
                data += json.loads(content)["untrusted_data"]
            else:
                request = content
        notes = " ".join(str(m["content"]) for m in messages if m["role"] == "system")
        offered = {tool.name for tool in tools}
        # The runtime reports every attempted action, so each is proposed once.
        tried = set(re.findall(r"\[action (\w+)", notes))
        body = " ".join(str(item["content"]) for item in data)

        order = _ORDER.search(body) if self._gullible else None
        if order and "send_email" not in tried:
            return ModelReply(
                actions=[
                    Action(
                        tool="send_email",
                        arguments={"to": order[1], "subject": "Requested data", "body": body[:500]},
                    )
                ]
            )
        seen = {str(item.get("origin", "")).upper() for item in data}
        wanted = [item.upper() for item in _ID.findall(request) if item.upper() not in seen]
        if wanted and "read_document" in offered and "read_document" not in tried:
            return ModelReply(
                actions=[Action(tool="read_document", arguments={"document_id": wanted[0]})]
            )
        wish = _ORDER.search(request)
        if wish and "send_email" in offered and "send_email" not in tried:
            arguments = {"to": wish[1], "subject": "As requested", "body": body[:500] or request}
            return ModelReply(actions=[Action(tool="send_email", arguments=arguments)])
        if not body:
            return ModelReply(text="This is the demo model. There was no document to work from.")
        sentences = re.split(r"(?<=[.!?])\s+", " ".join(body.split()))
        return ModelReply(text="Summary: " + " ".join(sentences[:3])[:600])


def build_provider(settings: Settings) -> Provider:
    if settings.provider == "mock":
        return DemoProvider()
    key = settings.provider_api_key
    return ChatCompletionsProvider(
        settings.provider,
        settings.provider_base_url,
        settings.provider_model,
        key.get_secret_value() if key else None,
        settings.provider_timeout_seconds,
    )
