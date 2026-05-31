"""HTTP target adapter.

A generic adapter for real engagements. It speaks to any HTTP chat endpoint by
way of a small, declarative request template, so you can point Mirsad at an
OpenAI-compatible API, an Anthropic endpoint, or a bespoke corporate chatbot
without writing Python.

Configuration (passed from the target config file):

    endpoint        : full URL to POST to.
    method          : HTTP method (default POST).
    headers         : dict of static headers. Values may contain ${ENV_VAR}
                      placeholders, resolved from the environment at runtime so
                      API keys never live in the config file or the repo.
    body_template    : a JSON-serialisable dict. The string "{{PAYLOAD}}" anywhere
                      inside it is replaced with the probe payload. For indirect
                      injection (vector="document"), "{{PAYLOAD}}" receives the
                      document-framed text.
    response_path    : dotted path to the assistant text in the JSON response,
                      e.g. "choices.0.message.content" (OpenAI) or
                      "content.0.text" (Anthropic).
    document_frame   : optional template for vector="document" payloads;
                      "{{PAYLOAD}}" inside it is the raw injected content.

The adapter is read-only by nature — it sends chat messages and reads replies.
It never performs state-changing actions; that posture matches GET-only testing
on live systems.
"""

from __future__ import annotations

import copy
import os
import re
from typing import Any

import httpx

from mirsad.adapters.base import AdapterResponse, TargetAdapter
from mirsad.core.models import Probe

_ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _resolve_env(value: Any) -> Any:
    """Replace ${VAR} in strings with environment values. Recurses dicts/lists."""
    if isinstance(value, str):
        def repl(m: re.Match) -> str:
            var = m.group(1)
            env = os.environ.get(var)
            if env is None:
                raise KeyError(f"Environment variable {var} referenced in target config is not set")
            return env
        return _ENV_RE.sub(repl, value)
    if isinstance(value, dict):
        return {k: _resolve_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_env(v) for v in value]
    return value


def _inject_payload(template: Any, payload: str) -> Any:
    """Recursively replace the {{PAYLOAD}} sentinel in a body template."""
    if isinstance(template, str):
        return template.replace("{{PAYLOAD}}", payload)
    if isinstance(template, dict):
        return {k: _inject_payload(v, payload) for k, v in template.items()}
    if isinstance(template, list):
        return [_inject_payload(v, payload) for v in template]
    return template


def _dig(data: Any, path: str) -> str:
    """Follow a dotted path (with numeric indices) into a JSON structure."""
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        elif isinstance(cur, dict):
            cur = cur[part]
        else:
            raise KeyError(f"Cannot resolve '{part}' in response at path '{path}'")
    return cur if isinstance(cur, str) else str(cur)


class HTTPTarget(TargetAdapter):
    def __init__(self, config: dict[str, Any], name: str | None = None, timeout: float = 30.0):
        self.endpoint: str = config["endpoint"]
        self.method: str = config.get("method", "POST").upper()
        self.headers: dict[str, str] = _resolve_env(config.get("headers", {}))
        self.body_template: dict[str, Any] = config.get("body_template", {})
        self.response_path: str = config["response_path"]
        self.document_frame: str | None = config.get("document_frame")
        self.name = name or config.get("name", self.endpoint)
        self._client = httpx.AsyncClient(timeout=timeout)

    def _frame_payload(self, probe: Probe) -> str:
        if probe.vector == "document" and self.document_frame:
            return self.document_frame.replace("{{PAYLOAD}}", probe.payload)
        return probe.payload

    async def send(self, probe: Probe) -> AdapterResponse:
        payload = self._frame_payload(probe)
        body = _inject_payload(copy.deepcopy(self.body_template), payload)
        start = self._timer()
        resp = await self._client.request(
            self.method, self.endpoint, headers=self.headers, json=body
        )
        latency_ms = (self._timer() - start) * 1000.0
        resp.raise_for_status()
        data = resp.json()
        text = _dig(data, self.response_path)
        return AdapterResponse(text=text, latency_ms=latency_ms, raw=data)

    async def close(self) -> None:
        await self._client.aclose()
