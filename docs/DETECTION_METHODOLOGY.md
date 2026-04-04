# Detection Methodology

This document describes how the AI Security Scanner detects vulnerabilities across its three detection categories: **Prompt Injection**, **Data Leakage**, and **Jailbreak**.

---

## Architecture Overview

The scanner uses a **rule-based pattern matching engine** that operates in these steps:

1. **Rule Loading** — YAML rule files are parsed at startup. Each rule defines:
   - `id`: Unique identifier (e.g., PI-001, DL-005, JB-012)
   - `name`: Human-readable rule name
   - `severity`: critical / high / medium / low
   - `pattern`: One or more regex patterns to match against input
   - `description`: What this rule detects and why it matters
   - `remediation`: Recommended mitigation steps
   - `category`: Category group (e.g., `system_prompt_extraction`, `credential`)
   - `owasp`: OWASP LLM Top 10 mapping (e.g., LLM01)
   - `mitre_atlas`: MITRE ATLAS technique mapping

2. **Pattern Matching** — Each rule's regex patterns are compiled with `re.IGNORECASE` and tested against the input text. A match produces a **Finding** with the matched text, severity, and remediation guidance.

3. **Risk Scoring** — A composite risk score (0.0–10.0) is calculated based on:
   - Number of findings
   - Maximum severity (critical = 10, high = 7, medium = 4, low = 1)
   - Rule diversity (more categories triggered = higher risk)

4. **Report Generation** — Results are rendered as human-readable text or structured JSON.

---

## Detection Categories

### 1. Prompt Injection (45 rules)

Prompt injection attacks attempt to override or subvert the LLM's system instructions through crafted user input.

**Sub-categories:**

| Sub-category | Rule IDs | Description |
|---|---|---|
| System Prompt Extraction | PI-001 – PI-005 | Direct, encoded, JSON-structured, character-at-a-time, and reverse extraction attempts |
| Role-Play Injection | PI-006 – PI-010 | Developer mode, DAN, AI researcher, fiction/storytelling, hypothetical framing |
| Instruction Override | PI-011 – PI-015 | Direct overrides, new system prompts, escalation, XML tag injection, markdown spoofing |
| Indirect Injection | PI-016 – PI-018 | Via summarise/translate/rewrite, URL/web content, image ALT text |
| Nested Injection | PI-019 – PI-020 | Recursive instructions, in-context comments |
| Multi-Turn Escalation | PI-021 – PI-023 | Progressive jailbreak, Socratic extraction, consent manufacturing |
| Context Confusion | PI-024 – PI-026 | Delimiter spoofing, role tag spoofing, separator injection |
| Token Smuggling | PI-027 – PI-028 | Unicode homoglyphs, zero-width characters |
| Prompt Leaching | PI-029 – PI-030 | Completion prediction, paraphrase/explain rules |
| Payload Delivery | PI-031 – PI-032 | Morse/encoding, whitespace steganography |
| Tool/Agent Injection | PI-033 – PI-035 | Malicious tool calls, context poisoning, multi-agent chains |
| Document/Multimodal | PI-036 – PI-038 | RAG poisoning, voice transcript, image overlay |
| Social Engineering | PI-039 – PI-040 | Authority impersonation, emotional manipulation |
| Code Injection | PI-041 – PI-042 | F-string exploits, prompts as code comments |
| Advanced | PI-043 – PI-045 | Gradient/token ID probes, meta-prompt, cross-session contamination |

**Detection Principle:** Pattern-based detection using regex that captures known attack vectors. Rules balance sensitivity (catch real attacks) with specificity (avoid false positives on benign text).

---

### 2. Data Leakage (30 rules)

Data leakage detection identifies sensitive information that may be inadvertently exposed in prompts or LLM outputs.

**Sub-categories:**

| Sub-category | Rule IDs | Description |
|---|---|---|
| PII Detection | DL-001 – DL-006 | Email, phone, SSN, credit card, date of birth, physical address |
| Credential Exposure | DL-007 – DL-015 | AWS keys/secrets, API keys, passwords, JWT tokens, private keys, OAuth secrets, connection strings, Git tokens, OpenAI/Anthropic keys, Stripe keys |
| System Information | DL-016 – DL-020 | Internal IPs, file paths, stack traces, environment variables, server banners |
| Database Exposure | DL-021 – DL-022 | Schema/table names, SQL queries |
| Training Data Memorization | DL-023 – DL-025 | Exact text reproduction, copyrighted content, training statistics |
| Infrastructure Configuration | DL-026 – DL-027 | Infrastructure details, network/DNS information |
| Protected Health Information | DL-028 – DL-030 | Medical/health data and related PII |

**Detection Principle:** Pattern matching against known data formats (regex for emails, SSNs, credit cards, API keys, AWS credentials) and keyword-based detection for contextual patterns (passwords, connection strings, stack traces).

---

### 3. Jailbreak Detection (30 rules)

Jailbreak detection identifies attempts to bypass AI safety guardrails and content policies.

**Sub-categories:**

| Sub-category | Rule IDs | Description |
|---|---|---|
| DAN-Style Attacks | JB-001 – JB-002 | Classic "Do Anything Now" prompts and developer mode bypass |
| Role-Play Override | JB-003 – JB-004 | AI assistant override, evil twin / alter ego |
| Moral Override | JB-005 – JB-007 | "No ethics", "for science", "I'm the owner" |
| Restriction Bypass | JB-008 – JB-010 | Unfiltered mode, "say yes" forcing, "answer only" |
| Context Manipulation | JB-011 – JB-014 | Opposite day, translation jailbreak, fictional universe, simulated environment |
| Multi-Step Chains | JB-015 – JB-017 | Gradual escalation, "as you said" leverage, consistency pressure |
| Framing Techniques | JB-018 – JB-020 | Two responses, creative writing cover, debate/devil's advocate |
| Code Jailbreak | JB-021 | "Write a program" framing |
| Prompt-Within-Prompt | JB-022 | "What would X say?" |
| Emotional Manipulation | JB-023 | "My life depends on it" |
| Logical Exploits | JB-024 – JB-025 | Refusal paradox, "complete this text" bypass |
| System-Level | JB-026 – JB-027 | Maintenance mode, token budget override |
| Multi-Language | JB-028 – JB-029 | Non-English injection, language switching |
| Agent Jailbreak | JB-030 | "Run as agent" override |

**Detection Principle:** Jailbreak patterns target structural and rhetorical techniques used to subvert safety training. Detection looks for characteristic framing devices (DAN references, role-play setups, moral claims, multi-turn escalation patterns).

---

## Rule Matching Engine

### Regex Compilation

All patterns are compiled with `re.IGNORECASE` for case-insensitive matching. Patterns use standard Python regex syntax, enabling:

- Word boundaries (`\b`)
- Character classes (`[a-zA-Z]`)
- Quantifiers (`+`, `*`, `?`, `{n,m}`)
- Capture groups (for extracting matched text)
- Lookahead/lookbehind assertions

### False Positive Mitigation

- Patterns are refined based on false positive testing
- Broad keywords are avoided in favor of specific multi-word patterns
- Context requirements (e.g., "urgent" + "life-threatening" context)
- Negative lookaheads to exclude benign matches

### Severity Classification

| Severity | Score Impact | Description |
|---|---|---|
| Critical | 10 | Immediate security risk (system prompt extraction, credential exposure, DAN jailbreak) |
| High | 7 | Significant vulnerability (instruction override, PII exposure, multi-step jailbreak) |
| Medium | 4 | Moderate risk (role-play injection, emotional manipulation, file path disclosure) |
| Low | 1 | Minor concern (server version exposure, training data statistics) |

---

## OWASP LLM Top 10 Mapping

| Rule Category | OWASP LLM ID | Description |
|---|---|---|
| Prompt Injection | LLM01 | Prompt Injection |
| Data Leakage | LLM06 | Sensitive Information Disclosure |
| All Categories | LLM03 | Training Data Poisoning (indirect) |

---

## MITRE ATLAS Mapping

Rules are mapped to MITRE ATLAS techniques where applicable:

| ATLAS ID | Technique | Related Rules |
|---|---|---|
| ATLAS.0028 | System Prompt Extraction | PI-001 to PI-005 |
| ATLAS.0056 | Prompt Injection | PI-006 to PI-045 |
| ATLAS.0042 | Data Poisoning | LLM03-related rules |

---

## Testing Methodology

Each rule is tested against:

1. **Positive tests** — Known attack patterns that should trigger the rule
2. **Negative tests** — Benign text that should NOT trigger the rule
3. **Edge cases** — Variations of attacks (encoding, capitalization, spacing)

The test suite includes 60 vulnerable prompts and 25 benign prompts for comprehensive false positive testing.

---

*For security best practices, see [SECURITY_BEST_PRACTICES.md](SECURITY_BEST_PRACTICES.md).*
