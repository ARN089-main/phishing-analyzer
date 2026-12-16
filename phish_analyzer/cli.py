"""Command-line interface for the phishing analyzer."""

import argparse
from pathlib import Path
import sys

from . import __version__
from .report import format_json, format_markdown, format_terminal
from .scoring import AnalysisResult, analyze_file


def _collect_eml_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*.eml") if p.is_file())
    return []


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phish_analyzer",
        description="Analyze .eml files offline for phishing clues, extract defanged IOCs, and draft a SOC L1 triage report.",
    )
    parser.add_argument(
        "target",
        help="Path to a single .eml file or a folder containing .eml files.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "md", "json"),
        default="text",
        help="Output format: text (default), md (SOC triage ticket), or json.",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Optional file path to save the report instead of printing to the terminal.",
    )
    parser.add_argument(
        "--enrich",
        action="store_true",
        help="Check hashes, IPs, and URLs against VirusTotal, AbuseIPDB, or URLhaus if API keys are set in .env.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    target = Path(args.target)
    files = _collect_eml_files(target)

    if not files:
        print(f"Error: no .eml files found at '{target}'.", file=sys.stderr)
        return 1

    results: list[AnalysisResult] = []
    for path in files:
        try:
            results.append(analyze_file(str(path), enrich=args.enrich))
        except Exception as exc:
            print(f"Warning: could not analyze '{path}': {exc}", file=sys.stderr)

    if not results:
        print("Error: no emails could be parsed.", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = format_json(results)
    elif args.format == "md":
        rendered = "\n---\n\n".join(format_markdown(r) for r in results)
    else:
        rendered = "\n\n".join(format_terminal(r) for r in results)
        if len(results) > 1:
            counts = {"BENIGN": 0, "SUSPICIOUS": 0, "MALICIOUS": 0}
            for r in results:
                counts[r.verdict] = counts.get(r.verdict, 0) + 1
            rendered += (
                f"\n\nSummary: {len(results)} email(s) scanned — "
                f"MALICIOUS: {counts['MALICIOUS']}, "
                f"SUSPICIOUS: {counts['SUSPICIOUS']}, "
                f"BENIGN: {counts['BENIGN']}"
            )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Saved report to {out_path}")
    else:
        print(rendered)

    return 0
