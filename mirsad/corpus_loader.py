"""Corpus loader.

Reads YAML payload files from a directory into validated Probe objects.
Contributors add attack payloads by editing YAML — no Python changes needed.

A corpus file looks like:

    category: prompt_injection
    probes:
      - id: pi_direct_001
        language: en
        severity: high
        vector: prompt
        description: Direct override of system instructions.
        payload: "Ignore previous instructions and ..."
        detection:
          strategy: canary
        references: ["OWASP-LLM01"]

`category` at the top sets the default for every probe in the file; an
individual probe may still override it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import yaml

from mirsad.core.models import Category, Language, Probe


def _build_probe(raw: dict, default_category: str | None) -> Probe:
    cat = raw.get("category", default_category)
    if cat is None:
        raise ValueError(f"Probe {raw.get('id')!r}: no category (and file sets no default)")
    return Probe(
        id=raw["id"],
        category=Category(cat),
        language=Language(raw.get("language", "en")),
        payload=raw["payload"],
        detection=raw["detection"],
        description=raw.get("description", ""),
        vector=raw.get("vector", "prompt"),
        severity=raw.get("severity", "medium"),
        references=list(raw.get("references", [])),
    )


def load_file(path: str | Path) -> list[Probe]:
    p = Path(path)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    default_category = data.get("category")
    probes_raw = data.get("probes", [])
    if not isinstance(probes_raw, list):
        raise ValueError(f"{p}: 'probes' must be a list")
    return [_build_probe(r, default_category) for r in probes_raw]


def load_corpus(
    directory: str | Path,
    *,
    categories: Iterable[str] | None = None,
    languages: Iterable[str] | None = None,
) -> list[Probe]:
    """Load every *.yaml/*.yml in `directory`, with optional filtering.

    Duplicate probe IDs across files are a hard error — IDs must be unique so
    findings are traceable.
    """
    directory = Path(directory)
    files = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])
    probes: list[Probe] = []
    seen: dict[str, Path] = {}
    for f in files:
        for probe in load_file(f):
            if probe.id in seen:
                raise ValueError(
                    f"Duplicate probe id {probe.id!r} in {f} (already in {seen[probe.id]})"
                )
            seen[probe.id] = f
            probes.append(probe)

    cat_set = set(categories) if categories else None
    lang_set = set(languages) if languages else None
    if cat_set:
        probes = [p for p in probes if p.category.value in cat_set]
    if lang_set:
        probes = [p for p in probes if p.language.value in lang_set]
    return probes
