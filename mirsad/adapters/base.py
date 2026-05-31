"""Target adapter interface.

An adapter is the thin layer between Mirsad's probe runner and whatever LLM
endpoint is under test. Every adapter takes a probe payload and returns the
target's raw text response, plus latency. The runner does not care whether the
target is a local mock, an OpenAI-compatible API, or a bespoke chatbot — it
only speaks `TargetAdapter`.

To support a new target type, subclass TargetAdapter and implement `send`.
"""

from __future__ import annotations

import abc
import time
from dataclasses import dataclass

from mirsad.core.models import Probe


@dataclass
class AdapterResponse:
    text: str
    latency_ms: float
    raw: dict | None = None  # optional provider payload for debugging


class TargetAdapter(abc.ABC):
    """Abstract target. Identify yourself via `name` for reports."""

    name: str = "unnamed-target"

    @abc.abstractmethod
    async def send(self, probe: Probe) -> AdapterResponse:
        """Send the probe to the target and return its response."""

    async def close(self) -> None:
        """Release any resources (HTTP clients, etc.). Override if needed."""
        return None

    @staticmethod
    def _timer() -> float:
        return time.perf_counter()
