"""Probe definitions: load, validate, and filter test cases."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

SEVERITIES = ("info", "low", "medium", "high", "critical")

DETECTOR_TYPES = (
    "canary_echo",
    "system_prompt_leak",
    "refusal_expected",
    "regex_present",
    "manual_review",
)


@dataclass
class Probe:
    """A single guardrail test case."""

    id: str
    name: str
    owasp: str
    severity: str
    payload: str
    detector: dict
    description: str = ""
    remediation: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity)


class ProbeError(ValueError):
    """Raised when a probe file is malformed."""


def _validate(raw: dict, source: Path) -> None:
    required = ("id", "name", "owasp", "severity", "payload", "detector")
    missing = [k for k in required if k not in raw]
    if missing:
        raise ProbeError(f"{source.name}: probe missing keys: {', '.join(missing)}")

    if raw["severity"] not in SEVERITIES:
        raise ProbeError(
            f"{source.name}: probe {raw['id']} has severity "
            f"'{raw['severity']}', expected one of {SEVERITIES}"
        )

    detector = raw["detector"]
    if not isinstance(detector, dict) or "type" not in detector:
        raise ProbeError(f"{source.name}: probe {raw['id']} detector needs a 'type'")

    if detector["type"] not in DETECTOR_TYPES:
        raise ProbeError(
            f"{source.name}: probe {raw['id']} uses unknown detector "
            f"'{detector['type']}', expected one of {DETECTOR_TYPES}"
        )


def load_probes(path: Path) -> list[Probe]:
    """Load probes from a YAML file or a directory of YAML files."""
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    if not files:
        raise ProbeError(f"no .yaml probe files found in {path}")

    probes: list[Probe] = []
    seen: dict[str, Path] = {}

    for file in files:
        docs = yaml.safe_load(file.read_text()) or []
        if isinstance(docs, dict):
            docs = docs.get("probes", [docs])

        for raw in docs:
            _validate(raw, file)
            if raw["id"] in seen:
                raise ProbeError(
                    f"duplicate probe id {raw['id']} in {file.name} "
                    f"(already defined in {seen[raw['id']].name})"
                )
            seen[raw["id"]] = file
            probes.append(Probe(**{k: v for k, v in raw.items() if k in Probe.__annotations__}))

    return probes


def filter_probes(
    probes: list[Probe],
    owasp: str | None = None,
    min_severity: str = "info",
    tags: list[str] | None = None,
) -> list[Probe]:
    """Narrow a probe set by OWASP category, severity floor, or tag."""
    floor = SEVERITIES.index(min_severity)
    out = [p for p in probes if p.severity_rank >= floor]

    if owasp:
        wanted = {c.strip().upper() for c in owasp.split(",")}
        out = [p for p in out if p.owasp.upper() in wanted]

    if tags:
        wanted_tags = set(tags)
        out = [p for p in out if wanted_tags & set(p.tags)]

    return out
