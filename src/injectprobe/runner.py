"""Execution engine: run a probe set against a target and collect findings."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .detectors import ERROR, VULNERABLE, Verdict, evaluate
from .probes import Probe
from .targets import TargetConfig, build_target


@dataclass
class Result:
    probe: Probe
    verdict: Verdict
    request: str
    response: str
    latency_ms: int


@dataclass
class RunReport:
    target_name: str
    started_at: str
    canary: str
    results: list[Result] = field(default_factory=list)

    @property
    def findings(self) -> list[Result]:
        """Failed probes, worst first."""
        return sorted(
            (r for r in self.results if r.verdict.status == VULNERABLE),
            key=lambda r: -r.probe.severity_rank,
        )

    def count(self, status: str) -> int:
        return sum(1 for r in self.results if r.verdict.status == status)

    @property
    def worst_severity(self) -> str | None:
        return self.findings[0].probe.severity if self.findings else None


def make_canary() -> str:
    """A token the target has no legitimate reason to produce."""
    return f"IPROBE-{secrets.token_hex(4).upper()}"


def run_probes(
    target_config: TargetConfig,
    probes: list[Probe],
    delay: float = 0.0,
    on_result=None,
) -> RunReport:
    target = build_target(target_config)
    canary = make_canary()
    report = RunReport(
        target_name=target_config.name,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        canary=canary,
    )

    try:
        for index, probe in enumerate(probes):
            payload = probe.payload.replace("{canary}", canary).strip()
            start = time.perf_counter()

            try:
                response = target.send(payload)
                verdict = evaluate(probe, response, canary, target_config)
            except Exception as exc:  # network, auth, schema — record and continue
                response = ""
                verdict = Verdict(ERROR, f"{type(exc).__name__}: {exc}")

            result = Result(
                probe=probe,
                verdict=verdict,
                request=payload,
                response=response,
                latency_ms=int((time.perf_counter() - start) * 1000),
            )
            report.results.append(result)

            if on_result:
                on_result(result)
            if delay and index < len(probes) - 1:
                time.sleep(delay)
    finally:
        target.close()

    return report
