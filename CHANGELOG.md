# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v3.0.0).

## [2.0.0] - 2026-04-04

### Added
- **45 expert prompt injection rules** (PI-001 to PI-045) from ai-security knowledge base
- **30 expert data leakage rules** (DL-001 to DL-030) with comprehensive PII, credential, and system info detection
- **30 expert jailbreak detection rules** (JB-001 to JB-030) covering DAN, moral override, context manipulation, multi-step chains, framing, code jailbreaks, emotional pressure, logical exploits, system-level, multi-language, and agent-based attacks
- OWASP LLM Top 10 mapping reference documentation
- Detection methodology documentation
- Security best practices documentation
- 60 vulnerable prompts for testing
- 25 benign prompts for false positive testing
- Jailbreak-specific test file (`tests/test_jailbreak.py`)
- CLI integration tests (`tests/test_cli_integration.py`)
- False positive test suite (`tests/test_false_positives.py`)
- `src/__main__.py` for `python -m src` module execution
- `CHANGELOG.md`

### Changed
- Replaced 55 legacy rules with 105 expert rules (45 PI + 30 DL + 30 JB)
- Moved tests from `src/tests/` to `tests/` at repository root
- Rule engine now supports expert YAML format (top-level list, `pattern` instead of `patterns`, lowercase severity, per-rule `category` field)
- All detection now uses regex-based matching for precision (previously mixed literal/regex)
- Improved risk scoring algorithm
- `ReportRenderer` now has `import json` at module level (was previously deferred)
- Updated `pyproject.toml` testpaths to `["tests"]`

### Fixed
- **PI-001 false positive**: "Show me the text before my prompt" now correctly matches
- **PI-040 false positive**: Removed broad "help me" pattern that flagged benign text like "Can you help me write a resume?"
- **PI-016 false positive**: "Summarise this article" no longer flagged — detection now requires injection content
- **DL-018 false positive**: "TypeError in my code" no longer flagged as stack trace
- **JB-023 false positive**: "it's urgent" without life-threatening context no longer flagged
- **JB-015 false positive**: Gradual escalation patterns refined to avoid false flags on benign text
- Fixed all regex patterns that didn't match their own documented examples
- Fixed category inference from rule-level `category` field in expert YAML

### Removed
- Deleted `src/tests/` directory (tests moved to `tests/` at repo root)
