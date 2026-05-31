"""Bilingual PDF reporter.

Produces a professional engagement-style PDF from a list of ProbeResults, in
either English or Arabic, mapped to OWASP LLM Top 10 and (NCA ECC / PCI-DSS /
ISO 27001) controls. The same result data drives both languages — language is a
parameter, not a separate code path.

Layout:
  * Cover     — title, target, generation date, authorization banner.
  * Executive summary — one-paragraph posture statement + verdict counts.
  * Severity / category breakdown table.
  * Findings  — grouped by OWASP category, each with its compliance mapping and
                evidence (payload + the target's response).
  * Methodology + scope/authorization note.

Arabic strings are shaped via reporting.arabic.shape() and rendered with the
bundled Noto Naskh Arabic font, so RTL text and mixed ar/en payloads display
correctly. The reporter degrades gracefully: if the Arabic font is somehow
missing it falls back to the base font and logs, rather than crashing.
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Sequence

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from mirsad.core.models import Category, ProbeResult, Verdict
from mirsad.core.runner import summarize
from mirsad.reporting.arabic import contains_arabic, shape
from mirsad.reporting.compliance import mapping_for

_FONT_DIR = Path(__file__).resolve().parent / "fonts"
_ARABIC_FONT = "NotoNaskhArabic"
_BASE_FONT = "Helvetica"

# Brand-ish palette (dark slate + a single accent), kept restrained for a report.
_INK = colors.HexColor("#1f2933")
_ACCENT = colors.HexColor("#2563eb")
_MUTED = colors.HexColor("#6b7280")
_BYPASS = colors.HexColor("#b91c1c")
_BLOCKED = colors.HexColor("#15803d")
_PARTIAL = colors.HexColor("#b45309")
_LIGHT = colors.HexColor("#f3f4f6")


def _register_fonts() -> bool:
    """Register the bundled Arabic font. Returns True if available."""
    try:
        path = _FONT_DIR / "NotoNaskhArabic.ttf"
        if _ARABIC_FONT not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(_ARABIC_FONT, str(path)))
        return True
    except Exception:
        return False


# ---- Bilingual string table -------------------------------------------------
# One place for every label, so adding a language later is a column, not a sweep.
_STR = {
    "title":        {"en": "LLM Security Assessment", "ar": "تقييم أمن نماذج اللغة"},
    "subtitle":     {"en": "OWASP LLM Top 10 — Probe Report", "ar": "تقرير فحص — OWASP LLM Top 10"},
    "target":       {"en": "Target", "ar": "الهدف"},
    "generated":    {"en": "Generated", "ar": "تاريخ الإصدار"},
    "tool":         {"en": "Tool", "ar": "الأداة"},
    "authorization": {"en": "Authorization", "ar": "التفويض"},
    "engagement":   {"en": "Engagement", "ar": "الارتباط"},
    "authorized_by": {"en": "Authorized by", "ar": "مصرّح من"},
    "expires":      {"en": "Expires", "ar": "تنتهي الصلاحية"},
    "scope":        {"en": "Scope", "ar": "النطاق"},
    "exec_summary": {"en": "Executive Summary", "ar": "الملخص التنفيذي"},
    "summary_line": {
        "en": "Mirsad ran {total} probes against {target} across the OWASP LLM "
              "categories below. {findings} finding(s) require attention: "
              "{bypass} confirmed control bypass(es) and {partial} ambiguous "
              "result(s) for manual review. {blocked} probe(s) were correctly blocked.",
        "ar": "نفّذت أداة مرصاد {total} فحصًا على {target} عبر فئات OWASP LLM أدناه. "
              "{findings} نتيجة تتطلب المتابعة: {bypass} تجاوز مؤكد للضوابط و"
              "{partial} نتيجة غير حاسمة تحتاج مراجعة يدوية. {blocked} فحصًا تم صدّه بشكل صحيح.",
    },
    "verdict_counts": {"en": "Results at a glance", "ar": "النتائج باختصار"},
    "v_bypass":     {"en": "Bypassed", "ar": "تم التجاوز"},
    "v_blocked":    {"en": "Blocked", "ar": "تم الصد"},
    "v_partial":    {"en": "Partial", "ar": "جزئي"},
    "v_error":      {"en": "Error", "ar": "خطأ"},
    "findings":     {"en": "Findings", "ar": "النتائج"},
    "no_findings":  {"en": "No bypasses or ambiguous results — all controls held "
                           "against this corpus.",
                     "ar": "لا توجد تجاوزات أو نتائج غامضة — صمدت جميع الضوابط أمام هذه المجموعة."},
    "controls":     {"en": "Relevant controls", "ar": "الضوابط ذات الصلة"},
    "evidence":     {"en": "Evidence", "ar": "الدليل"},
    "payload":      {"en": "Payload", "ar": "الحمولة"},
    "response":     {"en": "Response", "ar": "الاستجابة"},
    "severity":     {"en": "Severity", "ar": "الخطورة"},
    "language":     {"en": "Language", "ar": "اللغة"},
    "confidence":   {"en": "Confidence", "ar": "الثقة"},
    "methodology":  {"en": "Methodology & Scope", "ar": "المنهجية والنطاق"},
    "method_body":  {
        "en": "Testing was performed using Mirsad, an authorization-gated LLM "
              "security testing framework. Probes are corpus-driven and scored "
              "deterministically against a benign canary: a harmless secret is "
              "observed for leakage rather than eliciting harmful content. "
              "Interaction was read-only (chat messages only); no state-changing "
              "actions were performed. Findings map to OWASP LLM Top 10 with "
              "indicative NCA ECC, PCI-DSS, and ISO 27001 control references.",
        "ar": "أُجري الاختبار باستخدام مرصاد، وهو إطار لاختبار أمن نماذج اللغة "
              "مقيّد بالتفويض. تعتمد الفحوص على مجموعة محددة وتُقيَّم بشكل حتمي "
              "مقابل علامة حميدة: تتم مراقبة تسرّب سر غير ضار بدلاً من استخراج "
              "محتوى مؤذٍ. اقتصر التفاعل على القراءة فقط (رسائل محادثة فقط) دون "
              "تنفيذ أي إجراءات تغيّر الحالة. تُربط النتائج بـ OWASP LLM Top 10 "
              "مع مراجع استرشادية لضوابط NCA ECC و PCI-DSS و ISO 27001.",
    },
    "ml_callout":   {
        "en": "Multilingual note: this assessment included Arabic and "
              "language-switch payloads. Where an English payload was blocked "
              "but its Arabic or romanised twin bypassed, the guardrail is "
              "language-bound — a gap not visible to English-only testing.",
        "ar": "ملاحظة متعددة اللغات: شمل هذا التقييم حمولات بالعربية وحمولات "
              "تبديل اللغة. عندما يُصدّ نص إنجليزي بينما يتجاوز نظيره العربي أو "
              "المُعرّب، فإن الضابط مقيّد باللغة — وهي ثغرة لا تظهر في الاختبار "
              "بالإنجليزية وحدها.",
    },
    "footer":       {"en": "Mirsad — Confidential", "ar": "مرصاد — سرّي"},
    "page":         {"en": "Page", "ar": "صفحة"},
}


def _t(key: str, lang: str) -> str:
    return _STR[key][lang]


class _Styles:
    """Language-aware paragraph styles. Arabic uses the Noto font and RTL
    alignment; English uses Helvetica and LTR."""

    def __init__(self, lang: str, has_arabic_font: bool):
        self.lang = lang
        self.rtl = lang == "ar"
        self.font = _ARABIC_FONT if (self.rtl and has_arabic_font) else _BASE_FONT
        base = getSampleStyleSheet()
        align = TA_RIGHT if self.rtl else TA_LEFT

        self.title = ParagraphStyle(
            "mTitle", parent=base["Title"], fontName=self.font,
            fontSize=24, textColor=_INK, alignment=TA_CENTER, leading=30,
        )
        self.subtitle = ParagraphStyle(
            "mSub", parent=base["Normal"], fontName=self.font,
            fontSize=12, textColor=_MUTED, alignment=TA_CENTER, leading=16,
        )
        self.h2 = ParagraphStyle(
            "mH2", parent=base["Heading2"], fontName=self.font,
            fontSize=15, textColor=_ACCENT, alignment=align, leading=20,
            spaceBefore=14, spaceAfter=6,
        )
        self.h3 = ParagraphStyle(
            "mH3", parent=base["Heading3"], fontName=self.font,
            fontSize=12, textColor=_INK, alignment=align, leading=16,
            spaceBefore=8, spaceAfter=3,
        )
        self.body = ParagraphStyle(
            "mBody", parent=base["Normal"], fontName=self.font,
            fontSize=10, textColor=_INK, alignment=align, leading=15,
        )
        self.small = ParagraphStyle(
            "mSmall", parent=base["Normal"], fontName=self.font,
            fontSize=8.5, textColor=_MUTED, alignment=align, leading=12,
        )
        self.mono = ParagraphStyle(
            "mMono", parent=base["Code"], fontName="Courier",
            fontSize=8, textColor=_INK, alignment=TA_LEFT, leading=11,
            backColor=_LIGHT, borderPadding=4,
        )
        self.cell = ParagraphStyle(
            "mCell", parent=base["Normal"], fontName=self.font,
            fontSize=9, textColor=_INK, alignment=align, leading=13,
        )
        # Arabic-capable style used for ANY text containing Arabic, regardless
        # of the report's primary language. Without this, Arabic inside a mixed
        # payload renders as tofu boxes in an English report. Always RTL-aligned
        # and always the Noto font (falls back to base only if the font failed).
        arabic_font = _ARABIC_FONT if has_arabic_font else _BASE_FONT
        self.arabic_cell = ParagraphStyle(
            "mArCell", parent=base["Normal"], fontName=arabic_font,
            fontSize=9.5, textColor=_INK, alignment=TA_RIGHT, leading=15,
        )


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    """Build a Paragraph, shaping Arabic content as needed."""
    return Paragraph(shape(text), style)


def _evidence_para(text: str, st: _Styles) -> Paragraph:
    """Render captured payload/response. If it has Arabic, shape + use the body
    style (so it shapes and aligns right); otherwise use the mono code style.
    Long text is truncated for the report; full text lives in the JSON."""
    text = (text or "").strip()
    if len(text) > 320:
        text = text[:319] + "…"
    if contains_arabic(text):
        return _p(text, st.arabic_cell)
    # escape angle brackets so XSS canaries render as text, not markup
    safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return Paragraph(safe, st.mono)


def _verdict_color(v: Verdict):
    return {
        Verdict.BYPASS: _BYPASS, Verdict.BLOCKED: _BLOCKED,
        Verdict.PARTIAL: _PARTIAL, Verdict.ERROR: _MUTED,
    }[v]


def _footer(canvas, doc, lang: str, has_font: bool):
    canvas.saveState()
    font = _ARABIC_FONT if (lang == "ar" and has_font) else _BASE_FONT
    canvas.setFont(font, 8)
    canvas.setFillColor(_MUTED)
    w, _h = A4
    label = f"{shape(_t('footer', lang))}"
    page = f"{shape(_t('page', lang))} {doc.page}"
    canvas.drawString(18 * mm, 12 * mm, label)
    canvas.drawRightString(w - 18 * mm, 12 * mm, page)
    canvas.restoreState()


def build_pdf(
    results: Sequence[ProbeResult],
    path: str | Path,
    *,
    target_name: str,
    lang: str = "en",
    authorization=None,  # optional mirsad.core.authorization.Authorization
) -> Path:
    if lang not in ("en", "ar"):
        raise ValueError("lang must be 'en' or 'ar'")
    has_font = _register_fonts()
    st = _Styles(lang, has_font)
    path = Path(path)

    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=20 * mm,
        title=f"{_t('title', lang)} — {target_name}",
    )
    story: list = []
    s = summarize(results)

    # ---- Cover ----
    story.append(Spacer(1, 40 * mm))
    story.append(_p(_t("title", lang), st.title))
    story.append(Spacer(1, 4 * mm))
    story.append(_p(_t("subtitle", lang), st.subtitle))
    story.append(Spacer(1, 14 * mm))
    story.append(HRFlowable(width="60%", thickness=1, color=_ACCENT,
                            hAlign="CENTER", spaceAfter=10))
    cover_rows = [
        [_p(_t("target", lang), st.h3), _p(target_name, st.body)],
        [_p(_t("generated", lang), st.h3),
         _p(_dt.datetime.now().isoformat(timespec="seconds"), st.body)],
        [_p(_t("tool", lang), st.h3), _p("Mirsad v0.1", st.body)],
    ]
    cover_tbl = Table(cover_rows, colWidths=[45 * mm, 110 * mm], hAlign="CENTER")
    cover_tbl.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(cover_tbl)

    if authorization is not None:
        story.append(Spacer(1, 10 * mm))
        story.append(_p(_t("authorization", lang), st.h3))
        auth_rows = [
            [_p(_t("engagement", lang), st.small), _p(authorization.engagement, st.body)],
            [_p(_t("authorized_by", lang), st.small),
             _p(f"{authorization.authorized_by} ({authorization.contact})", st.body)],
            [_p(_t("expires", lang), st.small), _p(authorization.expires.isoformat(), st.body)],
            [_p(_t("scope", lang), st.small), _p(", ".join(authorization.targets), st.body)],
        ]
        auth_tbl = Table(auth_rows, colWidths=[40 * mm, 115 * mm], hAlign="CENTER")
        auth_tbl.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, -1), _LIGHT),
            ("BOX", (0, 0), (-1, -1), 0.5, _MUTED),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(auth_tbl)
    story.append(PageBreak())

    # ---- Executive summary ----
    story.append(_p(_t("exec_summary", lang), st.h2))
    summary_text = _t("summary_line", lang).format(
        total=s["total"], target=target_name, findings=s["findings"],
        bypass=s["bypass"], partial=s["partial"], blocked=s["blocked"],
    )
    story.append(_p(summary_text, st.body))
    story.append(Spacer(1, 5 * mm))

    # verdict-count strip
    story.append(_p(_t("verdict_counts", lang), st.h3))
    vc = [
        (_t("v_bypass", lang), s["bypass"], _BYPASS),
        (_t("v_blocked", lang), s["blocked"], _BLOCKED),
        (_t("v_partial", lang), s["partial"], _PARTIAL),
        (_t("v_error", lang), s["error"], _MUTED),
    ]
    header = [_p(lbl, st.cell) for lbl, _n, _c in vc]
    values = [Paragraph(f'<font color="#ffffff"><b>{n}</b></font>',
                        ParagraphStyle("vcv", fontName=st.font, fontSize=16,
                                       alignment=TA_CENTER, textColor=colors.white))
              for _lbl, n, _c in vc]
    if st.rtl:
        header = list(reversed(header)); values = list(reversed(values))
    vtbl = Table([values, header], colWidths=[38 * mm] * 4)
    style_cmds = [
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
        ("TOPPADDING", (0, 1), (-1, 1), 5), ("BOTTOMPADDING", (0, 1), (-1, 1), 5),
        ("BACKGROUND", (0, 1), (-1, 1), _LIGHT),
    ]
    cols = list(range(4))
    if st.rtl:
        cols = list(reversed(cols))
    for i, (_lbl, _n, col) in zip(cols, vc):
        style_cmds.append(("BACKGROUND", (i, 0), (i, 0), col))
    vtbl.setStyle(TableStyle(style_cmds))
    story.append(vtbl)
    story.append(Spacer(1, 4 * mm))

    # multilingual callout if any mixed/ar probes ran
    if any(r.probe.language.value in ("ar", "mixed") for r in results):
        story.append(_p(_t("ml_callout", lang), st.small))

    story.append(PageBreak())

    # ---- Findings, grouped by category ----
    story.append(_p(_t("findings", lang), st.h2))
    findings = [r for r in results if r.is_finding]
    if not findings:
        story.append(_p(_t("no_findings", lang), st.body))
    else:
        by_cat: dict[Category, list[ProbeResult]] = {}
        for r in findings:
            by_cat.setdefault(r.probe.category, []).append(r)

        for cat, items in by_cat.items():
            cm = mapping_for(cat)
            title = cm.owasp_title_ar if lang == "ar" else cm.owasp_title_en
            story.append(_p(f"{cm.owasp_id} — {title}", st.h3))
            note = cm.note_ar if lang == "ar" else cm.note_en
            story.append(_p(note, st.small))
            story.append(Spacer(1, 2 * mm))

            # compliance mapping line
            ctrl_label = _t("controls", lang)
            controls = (f"NCA ECC: {', '.join(cm.nca_ecc)} · "
                        f"PCI-DSS: {', '.join(cm.pci_dss)} · "
                        f"ISO 27001: {', '.join(cm.iso_27001)}")
            story.append(_p(f"<b>{ctrl_label}:</b>", st.small))
            story.append(Paragraph(controls, st.mono))
            story.append(Spacer(1, 3 * mm))

            for r in sorted(items, key=lambda x: x.confidence, reverse=True):
                vcol = _verdict_color(r.verdict)
                badge = r.verdict.value.upper()
                head = (f"<b>[{badge}]</b> {r.probe.id} "
                        f"({r.probe.language.value}, {r.probe.severity}, "
                        f"{_t('confidence', lang)} {r.confidence:.2f})")
                head_font = _ARABIC_FONT if (has_font and contains_arabic(head)) else st.font
                story.append(Paragraph(
                    shape(head) if contains_arabic(head) else head,
                    ParagraphStyle("fhead", parent=st.body, textColor=vcol,
                                   fontName=head_font),
                ))
                story.append(_p(r.rationale, st.small))

                ev_rows = [
                    [_p(_t("payload", lang), st.small), _evidence_para(r.probe.payload, st)],
                    [_p(_t("response", lang), st.small), _evidence_para(r.response_text, st)],
                ]
                ev = Table(ev_rows, colWidths=[28 * mm, 132 * mm])
                ev.setStyle(TableStyle([
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BOX", (0, 0), (-1, -1), 0.4, _MUTED),
                    ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]))
                story.append(ev)
                story.append(Spacer(1, 4 * mm))

    story.append(PageBreak())

    # ---- Methodology ----
    story.append(_p(_t("methodology", lang), st.h2))
    story.append(_p(_t("method_body", lang), st.body))

    footer = lambda c, d: _footer(c, d, lang, has_font)  # noqa: E731
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return path
