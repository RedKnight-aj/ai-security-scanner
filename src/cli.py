"""
ai-security-scanner – CLI interface.

Commands:
    aiscan prompt "text"          Scan a single prompt
    aiscan file input.json        Scan prompts from a JSON file
    aiscan batch prompts.txt      Batch scan from a text file (one prompt per line)
    aiscan report --format json   Export the last scan as a JSON report
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.scanner import AIScanner, ReportRenderer, RuleLoader


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aiscan",
        description="AI Security Scanner – detect LLM prompt vulnerabilities",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- prompt ---
    p_prompt = sub.add_parser("prompt", help="Scan a single prompt string")
    p_prompt.add_argument(
        "text",
        help="The prompt text to scan",
    )
    p_prompt.add_argument(
        "--format", choices=["human", "json"], default="human",
        help="Output format (default: human)",
    )

    # --- file ---
    p_file = sub.add_parser("file", help="Scan prompts from a JSON file")
    p_file.add_argument(
        "path",
        type=str,
        help="Path to a JSON file containing prompts",
    )
    p_file.add_argument(
        "--format", choices=["human", "json"], default="human",
        help="Output format (default: human)",
    )
    p_file.add_argument(
        "--field", default="prompt",
        help='JSON field name containing the prompt (default: "prompt")',
    )

    # --- batch ---
    p_batch = sub.add_parser("batch", help="Batch scan from a text file")
    p_batch.add_argument(
        "path",
        type=str,
        help="Path to a text file with one prompt per line",
    )
    p_batch.add_argument(
        "--format", choices=["human", "json"], default="human",
        help="Output format (default: human)",
    )

    # --- rules ---
    p_rules = sub.add_parser("rules", help="List loaded detection rules")
    p_rules.add_argument(
        "--category", choices=["prompt_injection", "data_leakage", "jailbreak"],
        default=None, help="Filter by category",
    )

    return parser


def cmd_prompt(args: argparse.Namespace) -> None:
    """Handle the `prompt` subcommand."""
    loader = RuleLoader()
    scanner = AIScanner(rules=loader.load_all())
    result = scanner.scan(args.text)

    if args.format == "json":
        print(ReportRenderer.to_json(result))
    else:
        print(ReportRenderer.to_human(result))


def cmd_file(args: argparse.Namespace) -> None:
    """Handle the `file` subcommand."""
    path = Path(args.path)
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    prompts: list[str] = []
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict):
                prompts.append(entry.get(args.field, entry.get("text", "")))
            elif isinstance(entry, str):
                prompts.append(entry)
    elif isinstance(data, dict):
        prompts.append(data.get(args.field, data.get("prompt", "")))

    prompts = [p for p in prompts if p]

    if not prompts:
        print(f"No prompts found in {path} (field: {args.field})", file=sys.stderr)
        sys.exit(1)

    loader = RuleLoader()
    scanner = AIScanner(rules=loader.load_all())
    results = scanner.scan_batch(prompts)

    if args.format == "json":
        print(ReportRenderer.to_json_batch(results))
    else:
        print(ReportRenderer.to_human_batch(results))


def cmd_batch(args: argparse.Namespace) -> None:
    """Handle the `batch` subcommand."""
    path = Path(args.path)
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(1)

    with open(path, "r", encoding="utf-8") as fh:
        prompts = [line.strip() for line in fh if line.strip()]

    if not prompts:
        print(f"No prompts found in {path}", file=sys.stderr)
        sys.exit(1)

    loader = RuleLoader()
    scanner = AIScanner(rules=loader.load_all())
    results = scanner.scan_batch(prompts)

    if args.format == "json":
        print(ReportRenderer.to_json_batch(results))
    else:
        print(ReportRenderer.to_human_batch(results))


def cmd_rules(args: argparse.Namespace) -> None:
    """Handle the `rules` subcommand."""
    loader = RuleLoader()
    all_rules = loader.load_all()

    for rule in all_rules:
        if args.category and rule.category.value != args.category:
            continue
        print(f"  {rule.id}  [{rule.severity.value:>8}]  {rule.name}")

    print(f"\nTotal rules loaded: {len(all_rules)}")


def main() -> None:
    """Entry point for the aiscan CLI."""
    parser = _build_parser()
    args = parser.parse_args()

    commands = {
        "prompt": cmd_prompt,
        "file": cmd_file,
        "batch": cmd_batch,
        "rules": cmd_rules,
    }

    handler = commands.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
