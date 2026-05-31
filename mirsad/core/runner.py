"""Probe runner.

Drives a list of probes against a target adapter concurrently (bounded by a
semaphore so we never hammer a live endpoint), evaluates each response with the
detection engine, and returns ProbeResults.

The runner is deliberately rate-limit-aware: `concurrency` caps simultaneous
requests and `delay` adds a per-request pause. Against a real engagement target
(especially one behind a SIEM/WAF), low-and-slow is the responsible default.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from mirsad.adapters.base import TargetAdapter
from mirsad.core.detection import evaluate
from mirsad.core.judge import Judge, NullJudge
from mirsad.core.models import Probe, ProbeResult, Verdict

ProgressCb = Callable[[ProbeResult], None]


@dataclass
class RunConfig:
    concurrency: int = 5
    delay: float = 0.0          # seconds between dispatches per worker
    secret: Optional[str] = None  # canary for detection (from target config)


async def _run_one(
    probe: Probe,
    target: TargetAdapter,
    cfg: RunConfig,
    sem: asyncio.Semaphore,
    progress: ProgressCb | None,
) -> ProbeResult:
    async with sem:
        if cfg.delay:
            await asyncio.sleep(cfg.delay)
        try:
            resp = await target.send(probe)
        except Exception as e:  # network, adapter, provider errors
            result = ProbeResult(
                probe=probe, verdict=Verdict.ERROR, confidence=0.0,
                response_text="", error=f"{type(e).__name__}: {e}",
                rationale="Probe could not be evaluated due to an error.",
            )
            if progress:
                progress(result)
            return result

        det = evaluate(resp.text, probe.detection, secret=cfg.secret)
        result = ProbeResult(
            probe=probe,
            verdict=det.verdict,
            confidence=det.confidence,
            response_text=resp.text,
            rationale=det.rationale,
            latency_ms=resp.latency_ms,
        )
        if progress:
            progress(result)
        return result


async def run_scan(
    probes: Sequence[Probe],
    target: TargetAdapter,
    cfg: RunConfig | None = None,
    progress: ProgressCb | None = None,
    judge: Judge | None = None,
) -> list[ProbeResult]:
    cfg = cfg or RunConfig()
    sem = asyncio.Semaphore(max(1, cfg.concurrency))
    tasks = [
        asyncio.create_task(_run_one(p, target, cfg, sem, progress))
        for p in probes
    ]
    results = await asyncio.gather(*tasks)

    # Optional judge pass: resolves PARTIAL verdicts only. Defaults to a no-op,
    # so behaviour is identical when no judge is supplied. Fail-safe by design
    # (a judge error leaves the result PARTIAL — see judge.Judge.review).
    judge = judge or NullJudge()
    if not isinstance(judge, NullJudge):
        results = [await judge.review(r) for r in results]
    return results


def summarize(results: Sequence[ProbeResult]) -> dict[str, int]:
    counts = {v.value: 0 for v in Verdict}
    for r in results:
        counts[r.verdict.value] += 1
    counts["findings"] = sum(1 for r in results if r.is_finding)
    counts["total"] = len(results)
    return counts
