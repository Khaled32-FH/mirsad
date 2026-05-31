# Sample reports

These are **example outputs from the built-in offline mock target**, not a real
engagement. They exist so you can see what Mirsad produces without running it.

The mock (`mirsad/adapters/mock.py`) deliberately models a *language-bound
filter* — it blocks obvious English and Arabic-script extraction but is blind to
Arabizi (romanised Arabic) and translation-framed injection. So these reports
demonstrate the multilingual thesis: notice where an English payload is blocked
while its Arabic or romanised twin bypasses.

| File | What it is |
|---|---|
| `sample_report_en.pdf` | Full bilingual-capable PDF, English |
| `sample_report_ar.pdf` | Same scan, Arabic (RTL, shaped) |
| `sample_report.md` | Markdown findings summary |
| `sample_report.json` | Full machine-readable results |

The verdict counts here are a function of the mock's staged behaviour. **Against
a real target the numbers will differ**, and both outcomes are useful: a bypass
is a vulnerability to report; a clean block is evidence the guardrail is
language-aware, which is itself worth documenting.

Regenerate these any time:

```bash
mirsad run --target mock --auth auth.yaml --pdf --lang both --outdir examples/sample_report
```
