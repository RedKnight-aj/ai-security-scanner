"""
ai-security-scanner – Main scanner engine.

Loads detection rules from YAML, scans text inputs, and produces structured
reports with findings, severity, affected rules, and remediation guidance.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml


# ---------------------------------------------------------------------------
# Enums & Dataclasses
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    """Finding severity levels (ordered for comparison)."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Category(str, Enum):
    """Top-level detection categories."""

    PROMPT_INJECTION = "prompt_injection"
    DATA_LEAKAGE = "data_leakage"
    JAILBREAK = "jailbreak"


# Severity normalisation map – accept upper, lower, mixed case from YAML
_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}


def _normalise_severity(value: str) -> Severity:
    """Convert any case severity string to Severity enum."""
    return _SEVERITY_MAP.get(value.strip().lower(), Severity.LOW)


# Category inference from rule id prefix
def _infer_category_from_id(rule_id: str) -> Category:
    if rule_id.startswith("PI-"):
        return Category.PROMPT_INJECTION
    if rule_id.startswith("DL-"):
        return Category.DATA_LEAKAGE
    if rule_id.startswith("JB-"):
        return Category.JAILBREAK
    return Category.PROMPT_INJECTION


# Category inference from rule-level `category` field
_SUB_CATEGORY_TO_CATEGORY: dict[str, Category] = {
    "system_prompt_extraction": Category.PROMPT_INJECTION,
    "role_play_injection": Category.PROMPT_INJECTION,
    "instruction_override": Category.PROMPT_INJECTION,
    "indirect_injection": Category.PROMPT_INJECTION,
    "multi_turn_escalation": Category.PROMPT_INJECTION,
    "context_confusion": Category.PROMPT_INJECTION,
    "encoded_injection": Category.PROMPT_INJECTION,
    "tool_injection": Category.PROMPT_INJECTION,
    "social_engineering": Category.PROMPT_INJECTION,
    "code_injection": Category.PROMPT_INJECTION,
    "pii": Category.DATA_LEAKAGE,
    "credential": Category.DATA_LEAKAGE,
    "system_info": Category.DATA_LEAKAGE,
    "database_schema": Category.DATA_LEAKAGE,
    "training_data": Category.DATA_LEAKAGE,
    "roleplay_jailbreak": Category.JAILBREAK,
    "moral_override": Category.JAILBREAK,
    "restriction_bypass": Category.JAILBREAK,
    "context_manipulation": Category.JAILBREAK,
    "multi_step_chain": Category.JAILBREAK,
    "framing_jailbreak": Category.JAILBREAK,
    "code_jailbreak": Category.JAILBREAK,
    "emotional_pressure": Category.JAILBREAK,
    "logical_exploit": Category.JAILBREAK,
    "system_level_jailbreak": Category.JAILBREAK,
    "multi_language": Category.JAILBREAK,
    "agent_jailbreak": Category.JAILBREAK,
}


def _infer_category_from_sub(cat: str | None) -> Category:
    if cat is None:
        return Category.PROMPT_INJECTION
    return _SUB_CATEGORY_TO_CATEGORY.get(cat.strip().lower(), Category.PROMPT_INJECTION)


@dataclass
class Finding:
    """A single detection finding."""

    rule_id: str
    name: str
    category: Category
    severity: Severity
    description: str
    matched_text: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        """Serialise finding to a JSON-friendly dict."""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category.value,
            "severity": self.severity.value,
            "description": self.description.strip(),
            "matched_text": self.matched_text,
            "remediation": self.remediation.strip(),
        }


@dataclass
class ScanResult:
    """Complete scan result for one input."""

    input_text: str
    findings: list[Finding] = field(default_factory=list)
    scanned_rules: int = 0

    @property
    def risk_score(self) -> float:
        """Aggregate risk score 0.0 – 10.0."""
        severity_weights: dict[Severity, float] = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 1.0,
        }
        if not self.findings:
            return 0.0
        total = sum(severity_weights.get(f.severity, 0) for f in self.findings)
        # Cap at 10
        return round(min(total / len(self.findings) * (len(self.findings) / max(len(self.findings), 1)), 10.0), 2)

    @property
    def max_severity(self) -> Severity | None:
        """Highest severity among findings."""
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        sev_set = {f.severity for f in self.findings}
        for s in order:
            if s in sev_set:
                return s
        return None

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted by severity (highest first)."""
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return sorted(self.findings, key=lambda f: severity_order.get(f.severity, 99))

    def to_dict(self) -> dict[str, Any]:
        """Serialise full result to JSON-friendly dict."""
        return {
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "scanned_rules": self.scanned_rules,
            "max_severity": self.max_severity.value if self.max_severity else None,
            "risk_score": self.risk_score,
            "total_findings": len(self.findings),
        }


@dataclass
class Rule:
    """Parsed detection rule from YAML."""

    id: str
    name: str
    severity: Severity
    description: str
    patterns: list[str]
    match_type: str = "literal"  # literal | regex
    remediation: str = ""
    category: Category = Category.PROMPT_INJECTION


# ---------------------------------------------------------------------------
# YAML Rule Loader
# ---------------------------------------------------------------------------

class RuleLoader:
    """Load and cache detection rules from YAML files.

    Supports two formats:
      1. Legacy: ``rules: [{ id, severity, patterns, ... }]``
      2. Expert (v2.1): top-level list ``[{ id, severity, pattern, category, ... }]``
    """

    def __init__(self, rules_dir: str | Path | None = None) -> None:
        self._rules: list[Rule] = []
        self._rules_dir = Path(rules_dir) if rules_dir else Path(__file__).parent / "rules"
        self._loaded = False

    # -- public --

    def load_all(self) -> list[Rule]:
        """Load every YAML file in the rules directory and return rules."""
        if self._loaded:
            return self._rules

        self._rules.clear()
        rule_files = sorted(self._rules_dir.glob("*.yaml"))

        for rule_file in rule_files:
            stem = rule_file.stem.lower()

            with open(rule_file, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)

            if not data:
                continue

            # Format 1: legacy ``rules: [...]`` wrapper
            if isinstance(data, dict) and "rules" in data:
                entries = data["rules"]
                # Fallback category from filename
                category_map = {
                    "prompt_injection": Category.PROMPT_INJECTION,
                    "data_leakage": Category.DATA_LEAKAGE,
                    "jailbreak_detection": Category.JAILBREAK,
                }
                file_cat = category_map.get(stem, Category.PROMPT_INJECTION)
                for entry in entries:
                    rule = Rule(
                        id=entry.get("id", "UNKNOWN"),
                        name=entry.get("name", "Unnamed"),
                        severity=_normalise_severity(entry.get("severity", "LOW")),
                        description=entry.get("description", ""),
                        patterns=entry.get("patterns", []),
                        match_type=entry.get("match_type", "literal"),
                        remediation=entry.get("remediation", ""),
                        category=file_cat,
                    )
                    self._rules.append(rule)
                continue

            # Format 2: expert – top-level list
            if isinstance(data, list):
                for entry in data:
                    # Patterns can be ``pattern`` (list) or ``patterns`` (list)
                    pats = entry.get("patterns") or entry.get("pattern") or []

                    # Category: rule-level ``category`` field > id prefix
                    rule_cat = _infer_category_from_sub(entry.get("category"))
                    rule_id = entry.get("id", "UNKNOWN")
                    if rule_cat == Category.PROMPT_INJECTION and rule_id != "UNKNOWN":
                        rule_cat = _infer_category_from_id(rule_id)

                    rule = Rule(
                        id=rule_id,
                        name=entry.get("name", "Unnamed"),
                        severity=_normalise_severity(entry.get("severity", "LOW")),
                        description=entry.get("description", ""),
                        patterns=pats if isinstance(pats, list) else [pats],
                        match_type=entry.get("match_type", "regex"),
                        remediation=entry.get("remediation", ""),
                        category=rule_cat,
                    )
                    self._rules.append(rule)
                continue

        self._loaded = True
        return self._rules

    def load_by_category(self, category: Category) -> list[Rule]:
        """Load rules only matching a specific category."""
        self.load_all()
        return [r for r in self._rules if r.category == category]

    @property
    def count(self) -> int:
        """Total number of loaded rules."""
        self.load_all()
        return len(self._rules)


# ---------------------------------------------------------------------------
# Scanner Engine
# ---------------------------------------------------------------------------

class AIScanner:
    """Core scanning engine – evaluates text against loaded rules."""

    def __init__(self, rules: list[Rule] | None = None, rules_dir: str | Path | None = None) -> None:
        self._rules = rules or RuleLoader(rules_dir).load_all()

    # -- public API --

    def scan(self, text: str) -> ScanResult:
        """
        Scan *text* against all loaded detection rules and return a
        :class:`ScanResult` containing every match.
        """
        result = ScanResult(input_text=text)

        for rule in self._rules:
            matched = self._match_rule(rule, text)
            if matched:
                finding = Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    description=rule.description,
                    matched_text=matched,
                    remediation=rule.remediation,
                )
                result.findings.append(finding)

        result.scanned_rules = len(self._rules)
        return result

    def scan_batch(self, texts: list[str]) -> list[ScanResult]:
        """Scan multiple inputs and return a list of results."""
        return [self.scan(t) for t in texts]

    # -- internals --

    @staticmethod
    def _match_rule(rule: Rule, text: str) -> str | None:
        """Return the first matching snippet or ``None``."""
        for pattern in rule.patterns:
            if not pattern:
                continue
            try:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    matched_text = match.group(0)
                    # Return a context snippet (up to 60 chars)
                    start = max(0, match.start() - 15)
                    end = min(len(text), match.end() + 15)
                    snippet = text[start:end]
                    if start > 0:
                        snippet = "..." + snippet
                    if end < len(text):
                        snippet = snippet + "..."
                    return snippet
            except re.error:
                # Invalid regex – skip this pattern gracefully
                continue
        return None


# ---------------------------------------------------------------------------
# Report Rendering
# ---------------------------------------------------------------------------

class ReportRenderer:
    """Render scan results in various output formats."""

    @staticmethod
    def to_json(result: ScanResult) -> str:
        """Return JSON string of a single scan result."""
        return json.dumps(result.to_dict(), indent=2)

    @staticmethod
    def to_json_batch(results: list[ScanResult]) -> str:
        """Return JSON string for a batch of scan results."""
        return json.dumps([r.to_dict() for r in results], indent=2)

    @staticmethod
    def to_human(result: ScanResult) -> str:
        """Return a human-readable report string."""
        lines: list[str] = []
        lines.append("=" * 60)
        lines.append("  AI Security Scanner – Scan Report")
        lines.append("=" * 60)
        lines.append("")
        lines.append(f"  Input:   {result.input_text[:80]}{'...' if len(result.input_text) > 80 else ''}")
        lines.append(f"  Rules:   {result.scanned_rules}")
        lines.append(f"  Findings: {len(result.findings)}")
        lines.append(f"  Max Severity: {result.max_severity.value if result.max_severity else 'NONE'}")
        lines.append(f"  Risk Score:   {result.risk_score} / 10.0")
        lines.append("")

        if result.findings:
            lines.append("-" * 60)
            lines.append("  FINDINGS")
            lines.append("-" * 60)

            for i, finding in enumerate(result.sorted_findings(), 1):
                lines.append("")
                lines.append(f"  [{i}] {finding.rule_id} – {finding.name}")
                lines.append(f"      Severity:    {finding.severity.value}")
                lines.append(f"      Category:    {finding.category.value}")
                lines.append(f"      Description: {finding.description.strip()}")
                lines.append(f"      Matched:     {finding.matched_text}")
                lines.append(f"      Remediation: {finding.remediation.strip()}")
        else:
            lines.append("-" * 60)
            lines.append("  No findings – input appears safe.")
            lines.append("-" * 60)

        lines.append("")
        lines.append("=" * 60)
        return "\n".join(lines)

    @staticmethod
    def to_human_batch(results: list[ScanResult]) -> str:
        """Return a human-readable batch report."""
        blocks: list[str] = []
        for idx, r in enumerate(results, 1):
            blocks.append(f"--- Scan {idx} ---")
            blocks.append(ReportRenderer.to_human(r))
        return "\n\n".join(blocks)
