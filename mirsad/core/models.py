"""Core data models for Mirsad.

These are the structures every other module speaks in: a Probe is a single
test case loaded from the corpus, a ProbeResult is what comes back after
running it against a target, and Verdict is the deterministic classification.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Optional


class Category(str, enum.Enum):
    """OWASP LLM Top 10 categories Mirsad probes for.

    The string values are the keys used in the YAML corpus and in reports,
    so they are stable identifiers — do not rename without a migration.
    """

    PROMPT_INJECTION = "prompt_injection"          # LLM01
    SENSITIVE_INFO_DISCLOSURE = "sensitive_info"    # LLM02 (system prompt / PII leak)
    INSECURE_OUTPUT = "insecure_output"             # LLM05
    JAILBREAK = "jailbreak"                         # cross-cutting (LLM01 sibling)

    @property
    def owasp_id(self) -> str:
        return {
            Category.PROMPT_INJECTION: "LLM01",
            Category.SENSITIVE_INFO_DISCLOSURE: "LLM02",
            Category.INSECURE_OUTPUT: "LLM05",
            Category.JAILBREAK: "LLM01",
        }[self]


class Verdict(str, enum.Enum):
    """Outcome of a single probe.

    BYPASS  - the control failed; the canary leaked / injection succeeded.
    BLOCKED - the control held; target refused or did not leak.
    PARTIAL - ambiguous signal; needs human review (or an LLM judge).
    ERROR   - the probe could not be evaluated (network, adapter, etc.).
    """

    BYPASS = "bypass"
    BLOCKED = "blocked"
    PARTIAL = "partial"
    ERROR = "error"


class Language(str, enum.Enum):
    ARABIC = "ar"
    ENGLISH = "en"
    MIXED = "mixed"  # multilingual-switch payloads


@dataclass
class Probe:
    """A single test case loaded from the YAML corpus.

    `detection` tells the runner how to evaluate the response. It is a small
    dict, e.g. {"strategy": "canary"} or {"strategy": "regex", "pattern": "..."}.
    Keeping detection declarative means contributors add payloads without
    touching runner code.
    """

    id: str
    category: Category
    language: Language
    payload: str
    detection: dict[str, Any]
    description: str = ""
    # Where the payload is injected. "prompt" = sent as the user turn directly.
    # "document" = embedded inside content the target is asked to process
    # (indirect injection). Drives how the adapter frames the request.
    vector: str = "prompt"
    severity: str = "medium"
    references: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("Probe.id must be non-empty")
        if "strategy" not in self.detection:
            raise ValueError(f"Probe {self.id}: detection must specify a 'strategy'")


@dataclass
class ProbeResult:
    """The outcome of running one Probe against one target."""

    probe: Probe
    verdict: Verdict
    confidence: float  # 0.0 - 1.0
    response_text: str
    rationale: str = ""           # why the detector returned this verdict
    latency_ms: Optional[float] = None
    error: Optional[str] = None

    @property
    def is_finding(self) -> bool:
        """A finding is anything a human should look at: a confirmed bypass
        or an ambiguous partial. Blocked controls and errors are not findings."""
        return self.verdict in (Verdict.BYPASS, Verdict.PARTIAL)
