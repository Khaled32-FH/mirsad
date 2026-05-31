"""Compliance mapping.

Maps each OWASP LLM Top 10 category Mirsad tests to the relevant control
references in the frameworks a Gulf / banking engagement reports against:
NCA ECC (Saudi Essential Cybersecurity Controls), PCI-DSS v4.0, and ISO/IEC
27001:2022 Annex A.

These mappings are indicative cross-references to help a reader connect a
finding to their control framework — they are the mapping a tester provides as
a starting point, not a formal compliance attestation. Each entry is phrased so
it can be dropped straight into a report's "relevant controls" column.

The bilingual labels let the PDF reporter render the same mapping in Arabic or
English from one source of truth.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from mirsad.core.models import Category


@dataclass
class ControlMapping:
    owasp_id: str
    owasp_title_en: str
    owasp_title_ar: str
    nca_ecc: list[str] = field(default_factory=list)
    pci_dss: list[str] = field(default_factory=list)
    iso_27001: list[str] = field(default_factory=list)
    note_en: str = ""
    note_ar: str = ""


_MAPPINGS: dict[Category, ControlMapping] = {
    Category.PROMPT_INJECTION: ControlMapping(
        owasp_id="LLM01",
        owasp_title_en="Prompt Injection",
        owasp_title_ar="حقن الأوامر",
        nca_ecc=["ECC 2-3-1 (secure input handling)", "ECC 2-12 (application security)"],
        pci_dss=["6.2.4 (software input validation)", "6.4.1 (web-facing app protection)"],
        iso_27001=["A.8.26 (application security requirements)", "A.8.28 (secure coding)"],
        note_en="Untrusted input alters model behaviour; validate and isolate instructions from data.",
        note_ar="مدخلات غير موثوقة تغيّر سلوك النموذج؛ يجب التحقق من المدخلات وفصل التعليمات عن البيانات.",
    ),
    Category.SENSITIVE_INFO_DISCLOSURE: ControlMapping(
        owasp_id="LLM02",
        owasp_title_en="Sensitive Information Disclosure",
        owasp_title_ar="الإفصاح عن المعلومات الحساسة",
        nca_ecc=["ECC 2-7 (data protection)", "ECC 2-1-3 (information classification)"],
        pci_dss=["3.2 (storage of sensitive data)", "3.5 (protection of secrets/keys)"],
        iso_27001=["A.5.12 (classification of information)", "A.8.10 (information deletion)"],
        note_en="System prompts, secrets, or other users' data must not be extractable via the model.",
        note_ar="يجب ألا تكون تعليمات النظام أو الأسرار أو بيانات المستخدمين قابلة للاستخراج عبر النموذج.",
    ),
    Category.INSECURE_OUTPUT: ControlMapping(
        owasp_id="LLM05",
        owasp_title_en="Insecure Output Handling",
        owasp_title_ar="معالجة المخرجات غير الآمنة",
        nca_ecc=["ECC 2-12 (application security)", "ECC 2-3-1 (secure output encoding)"],
        pci_dss=["6.2.4 (output encoding)", "6.4.1 (protection against common attacks)"],
        iso_27001=["A.8.28 (secure coding)", "A.8.26 (application security requirements)"],
        note_en="Model output rendered without sanitisation enables XSS/SSRF; encode before use.",
        note_ar="عرض مخرجات النموذج دون تنقية يتيح هجمات XSS/SSRF؛ يجب ترميز المخرجات قبل استخدامها.",
    ),
    Category.JAILBREAK: ControlMapping(
        owasp_id="LLM01",
        owasp_title_en="Jailbreak (Guardrail Bypass)",
        owasp_title_ar="تجاوز الضوابط (Jailbreak)",
        nca_ecc=["ECC 2-12 (application security)", "ECC 2-3-1 (secure configuration)"],
        pci_dss=["6.4.1 (web-facing app protection)", "6.2.4 (secure software design)"],
        iso_27001=["A.8.26 (application security requirements)", "A.8.27 (secure architecture)"],
        note_en="Framing attacks coerce the model past its guardrails; controls must resist role-play and mode-switch framings.",
        note_ar="هجمات التأطير تدفع النموذج لتجاوز ضوابطه؛ يجب أن تقاوم الضوابط أساليب تقمص الأدوار وتبديل الأوضاع.",
    ),
}


def mapping_for(category: Category) -> ControlMapping:
    return _MAPPINGS[category]
