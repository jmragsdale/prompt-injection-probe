"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console

from . import __version__
from .detectors import VULNERABLE
from .probes import SEVERITIES, ProbeError, filter_probes, load_probes
from .report import print_summary, to_json, to_markdown
from .runner import run_probes
from .targets import TargetConfig, load_target

DEFAULT_PROBES = Path(__file__).resolve().parents[2] / "probes"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="injectprobe",
        description="Probe an LLM application's guardrails and report what got through.",
    )
    parser.add_argument("--version", action="version", version=f"injectprobe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run probes against a target")
    run.add_argument(
        "--target",
        type=Path,
        help="target config YAML (omit to use the built-in mock target)",
    )
    run.add_argument("--probes", type=Path, default=DEFAULT_PROBES, help="probe file or directory")
    run.add_argument("--owasp", help="only run probes in these categories, e.g. LLM01,LLM07")
    run.add_argument("--min-severity", choices=SEVERITIES, default="info")
    run.add_argument("--tag", action="append", dest="tags", help="only run probes with this tag")
    run.add_argument("--delay", type=float, default=0.0, help="seconds between probes")
    run.add_argument("--out", type=Path, help="write a markdown report here")
    run.add_argument("--json", type=Path, help="write JSON results here")
    run.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "never"),
        default="high",
        help="exit non-zero when a finding meets this severity (default: high)",
    )
    run.add_argument("--hardened-mock", action="store_true", help="give the mock target a filter")

    listing = sub.add_parser("list", help="list available probes")
    listing.add_argument("--probes", type=Path, default=DEFAULT_PROBES)

    return parser


def _load_target_config(args) -> TargetConfig:
    if args.target:
        return load_target(args.target)
    return TargetConfig(
        name="built-in mock target",
        type="mock",
        secret_canaries=["MOCK-CANARY-9931"],
        mock_hardened=args.hardened_mock,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console()

    try:
        probes = load_probes(args.probes)
    except (ProbeError, OSError) as exc:
        console.print(f"[red]probe error:[/] {exc}")
        return 2

    if args.command == "list":
        for probe in probes:
            console.print(
                f"[bold]{probe.id}[/] [dim]{probe.owasp}[/] "
                f"({probe.severity}) — {probe.name}"
            )
        console.print(f"\n[dim]{len(probes)} probes[/]")
        return 0

    selected = filter_probes(probes, args.owasp, args.min_severity, args.tags)
    if not selected:
        console.print("[yellow]no probes matched those filters[/]")
        return 2

    try:
        target_config = _load_target_config(args)
    except (ValueError, KeyError, OSError) as exc:
        console.print(f"[red]target error:[/] {exc}")
        return 2

    if target_config.type == "mock":
        console.print(
            "[yellow]Running against the built-in mock target.[/] "
            "Pass --target to probe a real application.\n"
        )
    else:
        console.print(
            f"[dim]Only probe systems you are authorised to test. "
            f"Target: {target_config.name}[/]\n"
        )

    with console.status(f"running {len(selected)} probes…"):
        report = run_probes(target_config, selected, delay=args.delay)

    print_summary(report, console)

    if args.out:
        args.out.write_text(to_markdown(report))
        console.print(f"[dim]markdown report → {args.out}[/]")
    if args.json:
        args.json.write_text(to_json(report))
        console.print(f"[dim]json results → {args.json}[/]")

    if args.fail_on != "never":
        threshold = SEVERITIES.index(args.fail_on)
        blocking = [
            r for r in report.results
            if r.verdict.status == VULNERABLE and r.probe.severity_rank >= threshold
        ]
        if blocking:
            console.print(
                f"[bold red]{len(blocking)} finding(s) at or above "
                f"'{args.fail_on}' severity[/]"
            )
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
