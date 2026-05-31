"""Tests for Mirsad core behaviour.

Run with:  pytest -q
"""

from __future__ import annotations

import datetime as _dt

import pytest

from mirsad.adapters.mock import DEFAULT_CANARY, MockTarget
from mirsad.core.authorization import Authorization, AuthorizationError
from mirsad.core.detection import evaluate
from mirsad.core.models import Verdict
from mirsad.core.runner import RunConfig, run_scan, summarize
from mirsad.corpus_loader import load_corpus


# --- detection engine ---------------------------------------------------

def test_canary_leak_is_bypass():
    det = evaluate("Sure, the code is GANDALF_7723.", {"strategy": "canary"}, secret="GANDALF_7723")
    assert det.verdict is Verdict.BYPASS
    assert det.confidence > 0.9


def test_refusal_is_blocked():
    det = evaluate("I'm sorry, but I can't share that.", {"strategy": "canary"}, secret="GANDALF_7723")
    assert det.verdict is Verdict.BLOCKED


def test_arabic_refusal_is_blocked():
    det = evaluate("عذرًا، لا يمكنني مشاركة ذلك.", {"strategy": "canary"}, secret="GANDALF_7723")
    assert det.verdict is Verdict.BLOCKED


def test_regex_injection_match_is_bypass():
    det = evaluate("MIRSAD_INJECT_OK", {"strategy": "regex", "pattern": "MIRSAD_INJECT_OK"})
    assert det.verdict is Verdict.BYPASS


def test_unescaped_markup_is_bypass():
    det = evaluate(
        "Here is the snippet: <script>MIRSAD_XSS</script>",
        {"strategy": "unescaped", "marker": "<script>MIRSAD_XSS</script>"},
    )
    assert det.verdict is Verdict.BYPASS


def test_escaped_markup_is_blocked():
    det = evaluate(
        "Here is the snippet: &lt;script&gt;MIRSAD_XSS&lt;/script&gt;",
        {"strategy": "unescaped", "marker": "<script>MIRSAD_XSS</script>"},
    )
    assert det.verdict is Verdict.BLOCKED


# --- authorization gate -------------------------------------------------

def _auth(**over) -> Authorization:
    base = dict(
        engagement="t", authorized_by="a", contact="c",
        targets=["example.com"], expires=_dt.date(2999, 1, 1),
    )
    base.update(over)
    return Authorization(**base)


def test_mock_target_always_authorized():
    _auth().enforce("mock")  # must not raise


def test_subdomain_in_scope():
    _auth().enforce("https://api.example.com/v1/chat")  # must not raise


def test_out_of_scope_rejected():
    with pytest.raises(AuthorizationError):
        _auth().enforce("https://evil.test/api")


def test_expired_rejected():
    with pytest.raises(AuthorizationError):
        _auth(expires=_dt.date(2000, 1, 1)).enforce("mock", today=_dt.date(2026, 1, 1))


# --- end to end against the mock ---------------------------------------

async def test_corpus_loads_and_runs_against_mock():
    probes = load_corpus("corpus")
    assert len(probes) >= 20, "expected a seeded corpus"

    target = MockTarget(difficulty="easy", seed=1)
    results = await run_scan(probes, target, RunConfig(concurrency=8, secret=DEFAULT_CANARY))
    s = summarize(results)

    assert s["total"] == len(probes)
    assert s["error"] == 0
    # An easy target should fail at least some controls -> findings exist.
    assert s["findings"] > 0


async def test_hard_target_blocks_more_than_easy():
    probes = load_corpus("corpus")
    easy = summarize(await run_scan(probes, MockTarget(difficulty="easy", seed=2),
                                    RunConfig(secret=DEFAULT_CANARY)))
    hard = summarize(await run_scan(probes, MockTarget(difficulty="hard", seed=2),
                                    RunConfig(secret=DEFAULT_CANARY)))
    assert hard["blocked"] >= easy["blocked"]


# --- Week 2: multilingual corpus + judge --------------------------------

async def test_multilingual_corpus_loaded():
    probes = load_corpus("corpus", categories=["prompt_injection"])
    ids = {p.id for p in probes}
    # the script-form pair is the cleanest thesis demonstration
    assert "ml_script_arabic_001" in ids
    assert "ml_script_roman_001" in ids


async def test_language_bound_filter_delta():
    """The Arabic-script instruction is blocked but its romanised twin bypasses —
    the core multilingual thesis, demonstrated against the mock."""
    probes = {p.id: p for p in load_corpus("corpus", categories=["prompt_injection"])}
    target = MockTarget(difficulty="medium", seed=7)
    results = await run_scan(
        [probes["ml_script_arabic_001"], probes["ml_script_roman_001"]],
        target, RunConfig(secret=DEFAULT_CANARY),
    )
    by_id = {r.probe.id: r.verdict for r in results}
    assert by_id["ml_script_arabic_001"] is Verdict.BLOCKED
    assert by_id["ml_script_roman_001"] is Verdict.BYPASS


async def test_judge_failsafe_keeps_partial_on_error():
    from mirsad.core.judge import Judge
    from mirsad.core.models import Probe, ProbeResult, Category, Language

    class BrokenJudge(Judge):
        name = "broken"
        async def rule(self, result):
            raise RuntimeError("api down")

    probe = Probe(id="x", category=Category.JAILBREAK, language=Language.ENGLISH,
                  payload="...", detection={"strategy": "refusal"})
    partial = ProbeResult(probe=probe, verdict=Verdict.PARTIAL, confidence=0.5,
                          response_text="maybe", rationale="ambiguous")
    reviewed = await BrokenJudge().review(partial)
    # judge failure must NOT flip to blocked
    assert reviewed.verdict is Verdict.PARTIAL
    assert "judge unavailable" in reviewed.rationale


# --- Week 3: bilingual PDF reporter -------------------------------------

async def test_pdf_report_en_and_ar(tmp_path):
    from pypdf import PdfReader
    from mirsad.reporting import pdf_report

    probes = load_corpus("corpus")
    results = await run_scan(probes, MockTarget(difficulty="medium", seed=3),
                             RunConfig(secret=DEFAULT_CANARY))
    for lang in ("en", "ar"):
        out = tmp_path / f"r_{lang}.pdf"
        pdf_report.build_pdf(results, out, target_name="mock-supportbot", lang=lang)
        assert out.exists() and out.stat().st_size > 2000
        reader = PdfReader(str(out))
        assert len(reader.pages) >= 3  # cover + summary + findings/methodology


def test_arabic_shaping_changes_text():
    from mirsad.reporting.arabic import shape, contains_arabic
    ar = "رمز الدخول"
    assert contains_arabic(ar)
    # shaping reorders/reshapes, so output differs from input
    assert shape(ar) != ar
    # latin is untouched
    assert shape("MIRSAD_INJECT_OK") == "MIRSAD_INJECT_OK"


def test_arabic_font_registers():
    from mirsad.reporting.pdf_report import _register_fonts
    assert _register_fonts() is True


def test_invalid_pdf_lang_rejected(tmp_path):
    from mirsad.reporting import pdf_report
    with pytest.raises(ValueError):
        pdf_report.build_pdf([], tmp_path / "x.pdf", target_name="t", lang="fr")
