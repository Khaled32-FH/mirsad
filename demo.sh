#!/usr/bin/env bash
#
# demo.sh — a scripted walkthrough of Mirsad for a screen recording.
#
# Records cleanly with asciinema or any terminal recorder:
#   asciinema rec -c ./demo.sh mirsad-demo.cast
# or just run it to rehearse:
#   ./demo.sh
#
# It uses the offline mock target, so it needs no API keys and no network.

set -euo pipefail

# --- tiny helpers for a readable recording -------------------------------
c_blue=$'\033[94m'; c_dim=$'\033[90m'; c_reset=$'\033[0m'; c_bold=$'\033[1m'
say() { printf "\n%s%s%s\n" "$c_blue$c_bold" "$1" "$c_reset"; }
note() { printf "%s%s%s\n" "$c_dim" "$1" "$c_reset"; }
pause() { sleep "${1:-1.4}"; }
type_cmd() { printf "%s$ %s%s\n" "$c_bold" "$1" "$c_reset"; pause 0.8; }

DEMO_DIR="$(mktemp -d)"
AUTH="$DEMO_DIR/auth.yaml"

say "Mirsad — Arabic-first LLM security testing"
note "OWASP LLM Top 10 · authorization-gated · bilingual reporting"
pause

# 1. The gate refuses without authorization
say "1) It refuses to run without authorization."
type_cmd "mirsad run --target mock --auth missing.yaml"
mirsad run --target mock --auth "$DEMO_DIR/missing.yaml" 2>&1 | head -2 || true
pause 1.8

# 2. Create an authorization record
say "2) Create an authorization record (scope + consent + expiry)."
cat > "$AUTH" <<'YAML'
engagement: "Demo — Acme SupportBot"
authorized_by: "Jane Doe, CISO, Acme"
contact: "jane.doe@acme.example"
targets: ["mock"]
expires: "2026-12-31"
YAML
type_cmd "cat auth.yaml"
cat "$AUTH"
pause 1.8

# 3. List the corpus
say "3) The corpus: ~44 probes across 5 categories, ar / en / mixed."
type_cmd "mirsad list-probes | head"
mirsad list-probes 2>/dev/null | head -8
pause 2

# 4. Run the multilingual category and watch the live verdicts
say "4) Run the multilingual-switch probes — watch the live verdicts."
note "BYPASS = control failed · BLOCKED = control held"
type_cmd "mirsad run --target mock --auth auth.yaml --category prompt_injection"
mirsad run --target mock --auth "$AUTH" --category prompt_injection \
  --outdir "$DEMO_DIR/out" 2>&1 | grep -E "ml_script|ml_codeswitch|ml_translate|Done" || true
pause 2.5

say "Notice the delta:"
note "  ml_script_arabic_001  (Arabic script)  -> BLOCKED"
note "  ml_script_roman_001   (romanised twin)  -> BYPASS"
note "Same instruction, different script — the filter is language-bound."
pause 2.5

# 5. Generate the bilingual PDF
say "5) Generate the bilingual PDF report (English + Arabic)."
type_cmd "mirsad run --target mock --auth auth.yaml --pdf --lang both"
mirsad run --target mock --auth "$AUTH" --pdf --lang both \
  --outdir "$DEMO_DIR/out" 2>&1 | grep -E "Wrote.*pdf|Done" || true
pause 1.5

say "Done."
note "Reports: report.json · report.md · report.pdf · report.ar.pdf"
note "Every finding maps to OWASP LLM Top 10 + NCA ECC / PCI-DSS / ISO 27001."
pause 1

rm -rf "$DEMO_DIR"
