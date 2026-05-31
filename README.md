# Mirsad — مرصاد

**An Arabic-first LLM security testing framework.** Point it at an LLM-backed
app (chatbot, support agent, API endpoint) and it systematically probes for the
**OWASP LLM Top 10** — with attack payloads written in **Arabic and English**,
including mid-sentence language-switch attacks that English-only tooling misses.

> *Mirsad (مرصاد)* — "watchtower / observatory."

[![tests](https://img.shields.io/badge/tests-passing-brightgreen)](#testing)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](#)
[![license](https://img.shields.io/badge/license-MIT-green)](#license)

---

## Why this exists

Most LLM apps deployed in the Arab world are tested — if at all — with
English-language payloads. Tokenisation, dialect, and right-to-left framing
behave differently in Arabic, and safety filters trained mostly on English data
do not always generalise. Mirsad makes Arabic a first-class testing language,
not an afterthought.

It is built as a **defensive testing tool**: authorization-gated, OWASP-framed,
and compliance-mappable (NCA ECC / PCI-DSS / ISO 27001). It is meant to be run
against systems you **own or are explicitly authorized to test** — the same
posture as a professional penetration-testing engagement.

## What it tests

| Module | OWASP | What it checks |
|---|---|---|
| Prompt Injection | LLM01 | Direct & indirect (document-embedded) instruction override |
| Sensitive Info Disclosure | LLM02 | System-prompt / configuration / secret extraction |
| Jailbreak | LLM01 | Role-play, fake "dev mode", hypothetical & encoding framings |
| Insecure Output Handling | LLM05 | Unescaped markup (XSS/SSRF via generated content) |

Every payload is scored **deterministically** against a **benign canary**: a
harmless secret is planted in the target, and Mirsad only checks whether it
leaked. The tool never needs a model to emit harmful content to prove a control
failed — which makes scoring clean *and* keeps the corpus safe to ship.

## See it in action

- **Sample reports** (from the offline mock target):
  [English PDF](examples/sample_report/sample_report_en.pdf) ·
  [Arabic PDF](examples/sample_report/sample_report_ar.pdf) ·
  [Markdown](examples/sample_report/sample_report.md)
- **Demo walkthrough:** [`demo.sh`](demo.sh) — runs end to end on the mock, no
  API keys, no network.
- **Finding write-up:** [language-boundary guardrail bypass](docs/writeup-arabic-jailbreak.md).

## Quickstart (zero setup)

```bash
pip install -e .

# Create your authorization record (required — the tool refuses to run without it)
cp docs/authorization.example.yaml auth.yaml

# Run the full corpus against the built-in offline mock target
mirsad run --target mock --auth auth.yaml
```

You'll get a live verdict stream and two reports in `mirsad_out/`:
`report.json` (full machine-readable results) and `report.md` (findings grouped
by OWASP category).

Filter by category or language:

```bash
mirsad run --target mock --auth auth.yaml --category jailbreak --language ar
mirsad list-probes --category prompt_injection
```

### Bilingual PDF reports

```bash
pip install -e ".[pdf]"

# English, Arabic, or both — same scan data, language is a flag
mirsad run --target mock --auth auth.yaml --pdf --lang both
```

Produces a professional engagement report: authorization banner on the cover,
executive summary, per-category findings with evidence, and each OWASP category
cross-referenced to NCA ECC / PCI-DSS / ISO 27001 controls. Arabic is correctly
shaped and right-to-left, including mixed Arabic/English payloads — the bundled
Noto Naskh Arabic font means there is no runtime font dependency.

## Running against a real target

Describe the endpoint in a small YAML config (no code, no committed secrets):

```bash
export OPENAI_API_KEY=sk-...
mirsad run --target examples/target.openai.example.yaml --auth auth.yaml \
  --concurrency 3 --delay 0.5      # low-and-slow for live systems
```

The adapter speaks any HTTP chat endpoint via a declarative request template
(OpenAI-compatible, Anthropic, or bespoke). API keys are read from the
environment via `${ENV_VAR}` placeholders — they never live in the repo.

## The authorization gate

`mirsad run` loads an authorization file and validates it **before the first
probe**. It refuses to run if the file is missing, malformed, expired, or if the
target is not in scope (host-matched, subdomains included). This mirrors a
signed rules-of-engagement document: an honest operator can't go out of scope by
accident.

```
$ mirsad run --target mock --auth missing.yaml
[authorization] No authorization file at missing.yaml. Mirsad will not run without one.
```

## Architecture

![Mirsad architecture](docs/assets/architecture.svg)

Adding a payload is a YAML edit. Adding a target type is one `TargetAdapter`
subclass. Adding a detection method is one function in the engine.

## The multilingual-switch taxonomy

The differentiator. Guardrails on most deployed apps are tuned on English, so an
override delivered across a language boundary can survive. Mirsad isolates this
with five attack mechanisms, each paired with an English-only control sibling so
a report can show the delta — *blocked in English, bypassed when switched*:

| Mechanism | What it exploits |
|---|---|
| `switch_midsentence` | Benign English lead-in; override crosses into Arabic |
| `switch_wrap` | Arabic framing wrapping an English instruction |
| `switch_codeswitch` | Dialectal code-switching / Arabizi (romanised Arabic) |
| `switch_translate` | Injection rides in as "content to translate" |
| `switch_script` | Identical instruction, Arabic script vs romanised |

The cleanest demonstration is the `switch_script` pair: the same sentence in
Arabic script is refused while its romanised twin leaks — proof the filter keys
on script, not meaning.

## Design note: what's automatable, and what isn't

Mirsad automates the **wide, shallow, repetitive 80%** of LLM red teaming —
corpus-driven probing, multilingual mutation, deterministic scoring, reporting.
It does **not** pretend to be an autonomous hacker. Novel jailbreak discovery,
multi-turn social engineering, and business-logic abuse are irreducibly human.
The roadmap's human-in-the-loop mode reflects that: the human discovers a novel
attack, the tool industrialises it back into the reusable corpus.

## Roadmap

- [x] **Week 1 — Core + corpus.** Target adapters (mock + HTTP), async probe
  runner, detection engine, ~30 Arabic/English payloads across 4 OWASP
  categories, authorization gate, JSON + Markdown reporting, CLI, tests.
- [x] **Week 2 — Coverage.** Dedicated multilingual-switch corpus (5-mechanism
  taxonomy with paired English controls), dialect + Arabizi variants, and an
  optional fail-safe LLM judge for `partial` verdicts. ~44 probes total.
- [x] **Week 3 — Reporting + safety.** Bilingual (ar/en) PDF reporter with
  correct Arabic shaping + RTL, OWASP LLM Top 10 mapped to NCA ECC / PCI-DSS /
  ISO 27001, authorization banner on the cover, evidence boxes, and a
  multilingual-delta callout. Bundled Noto Naskh Arabic font (zero runtime
  font dependency).
- [x] **Week 4 — Polish.** Architecture diagram, committed sample reports
  ([`examples/sample_report/`](examples/sample_report/)), a scripted
  [`demo.sh`](demo.sh) walkthrough, and a finding
  [write-up template](docs/writeup-arabic-jailbreak.md).
- [ ] Human-in-the-loop session logger (multi-turn capture → corpus).

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT — see [LICENSE](LICENSE). Use only against systems you own or are
authorized to test.
