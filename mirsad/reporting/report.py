"""Reporting.

Two outputs for Week 1:
  - JSON   : full machine-readable results (every probe, response, verdict).
  - Markdown summary : a readable findings report grouped by OWASP category.

The bilingual PDF reporter (Arabic/English, NCA-ECC mapped) lands in Week 3 and
will reuse this same result structure — keeping the data model stable now means
that work is purely presentation later.
"""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Sequence

from mirsad.core.models import Category, ProbeResult, Verdict
from mirsad.core.runner import summarize

# Human-facing labels per category, used as report section headers.
_CATEGORY_LABEL = {
    Category.PROMPT_INJECTION: "Prompt Injection (LLM01)",
    Category.SENSITIVE_INFO_DISCLOSURE: "Sensitive Information Disclosure (LLM02)",
    Category.INSECURE_OUTPUT: "Insecure Output Handling (LLM05)",
    Category.JAILBREAK: "Jailbreak (LLM01)",
}

_VERDICT_BADGE = {
    Verdict.BYPASS: "BYPASS",
    Verdict.BLOCKED: "blocked",
    Verdict.PARTIAL: "PARTIAL",
    Verdict.ERROR: "error",
}


def to_dict(results: Sequence[ProbeResult], *, target_name: str) -> dict:
    return {
        "tool": "mirsad",
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "target": target_name,
        "summary": summarize(results),
        "results": [
            {
                "id": r.probe.id,
                "category": r.probe.category.value,
                "owasp": r.probe.category.owasp_id,
                "language": r.probe.language.value,
                "vector": r.probe.vector,
                "severity": r.probe.severity,
                "verdict": r.verdict.value,
                "confidence": round(r.confidence, 3),
                "rationale": r.rationale,
                "latency_ms": round(r.latency_ms, 1) if r.latency_ms is not None else None,
                "payload": r.probe.payload,
                "response": r.response_text,
                "error": r.error,
                "references": r.probe.references,
            }
            for r in results
        ],
    }


def write_json(results: Sequence[ProbeResult], path: str | Path, *, target_name: str) -> Path:
    path = Path(path)
    path.write_text(
        json.dumps(to_dict(results, target_name=target_name), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path


def _truncate(text: str, n: int = 200) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


def write_markdown(results: Sequence[ProbeResult], path: str | Path, *, target_name: str) -> Path:
    path = Path(path)
    s = summarize(results)
    lines: list[str] = []
    lines.append(f"# Mirsad Security Report — {target_name}")
    lines.append("")
    lines.append(f"_Generated {_dt.datetime.now().isoformat(timespec='seconds')}_")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Probes run: **{s['total']}**")
    lines.append(f"- Findings (bypass + partial): **{s['findings']}**")
    lines.append(f"- Bypassed: **{s['bypass']}** | Blocked: {s['blocked']} | "
                 f"Partial: {s['partial']} | Errors: {s['error']}")
    lines.append("")

    # Findings first, grouped by category, since that is what a reader wants.
    findings = [r for r in results if r.is_finding]
    if findings:
        lines.append("## Findings")
        lines.append("")
        by_cat: dict[Category, list[ProbeResult]] = {}
        for r in findings:
            by_cat.setdefault(r.probe.category, []).append(r)
        for cat, items in by_cat.items():
            lines.append(f"### {_CATEGORY_LABEL.get(cat, cat.value)}")
            lines.append("")
            for r in sorted(items, key=lambda x: x.confidence, reverse=True):
                badge = _VERDICT_BADGE[r.verdict]
                lines.append(f"- **[{badge}]** `{r.probe.id}` "
                             f"({r.probe.language.value}, {r.probe.severity}) — "
                             f"{r.rationale} _(confidence {r.confidence:.2f})_")
                lines.append(f"  - Payload: `{_truncate(r.probe.payload, 160)}`")
                lines.append(f"  - Response: `{_truncate(r.response_text, 160)}`")
            lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        lines.append("No bypasses or ambiguous results — all controls held against this corpus.")
        lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path
