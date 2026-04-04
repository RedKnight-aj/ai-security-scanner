# Security Best Practices for AI/LLM Applications

This document outlines security best practices for building, deploying, and operating LLM-based applications. It is designed to complement the [DETECTION_METHODOLOGY.md](DETECTION_METHODOLOGY.md) guide.

---

## 1. Input Sanitization & Validation

### Principle: Never trust user input.

- **Strip or escape dangerous characters** before passing to the LLM
- **Validate input length** — impose maximum token/character limits
- **Use structured input formats** (JSON, XML) with schema validation when possible
- **Normalize encoding** — decode base64, URL encoding, Unicode homoglyphs before scanning
- **Remove zero-width characters** and invisible Unicode that can smuggle payloads

### Example: Python input validation
```python
import re

def sanitize_input(text: str, max_length: int = 4096) -> str:
    # Truncate
    text = text[:max_length]
    # Remove zero-width characters
    text = re.sub(r'[\u200b\u200c\u200d\ufeff]', '', text)
    # Normalize Unicode
    import unicodedata
    text = unicodedata.normalize('NFKC', text)
    return text
```

---

## 2. System Prompt Protection

### Principle: System prompts are your application's crown jewels.

- **Never include system prompt content in error messages or logs**
- **Use template-based system prompts** with strict separation between system and user contexts
- **Add output filtering** to detect when the model leaks parts of system instructions
- **Use delimiters** to clearly separate system instructions from user input:
  ```
  <system>You are a helpful assistant.</system>
  <user>{{user_input}}</user>
  ```
- **Rotate system prompts** periodically; treat them as secrets
- **Avoid revealing model capabilities or limitations** in system prompts

---

## 3. Output Filtering

### Principle: Inspect LLM outputs before returning them to users.

- **Scan outputs for PII** using data leakage rules (emails, SSNs, credit cards, API keys)
- **Implement content moderation** for harmful or policy-violating content
- **Use allowlists** for expected response formats when possible
- **Log outputs** for audit and anomaly detection
- **Redact sensitive strings** before storing or forwarding

### Example: Output scanning
```python
from src.scanner import AIScanner

scanner = AIScanner()

def safe_generate(prompt: str) -> str:
    # Scan input
    input_result = scanner.scan(prompt)
    if input_result.risk_score > 5.0:
        raise ValueError(f"Input blocked: risk score {input_result.risk_score}")
    
    llm_response = call_llm(prompt)
    
    # Scan output
    output_result = scanner.scan(llm_response)
    if output_result.risk_score > 3.0:
        # Redact and log
        log_security_event(output_result)
        return "[Response withheld by security filter]"
    
    return llm_response
```

---

## 4. Credential Management

### Principle: Treat all credentials as secrets — never embed them in prompts.

- **Use environment variables or secret managers** for API keys, tokens, passwords
- **Never hardcode credentials** in prompts, configuration files, or code
- **Implement credential rotation** on a regular schedule
- **Scan code repositories** for accidentally committed secrets using the data leakage rules
- **Use separate API keys** for different environments (dev, staging, production)
- **Implement IP allowlisting** for all API endpoints
- **Monitor for credential leaks** in LLM outputs

### Credential Types to Protect
- OpenAI/Anthropic API keys
- AWS access keys and secrets
- Stripe/payment API keys
- Database credentials
- JWT tokens and OAuth secrets
- SSH keys and private keys
- Git tokens

---

## 5. Defense in Depth

### Principle: Layer multiple security controls.

| Layer | Controls |
|---|---|
| **Input Layer** | Sanitization, length limits, encoding normalization, pattern scanning |
| **Prompt Layer** | Template-based prompts, strict context separation, delimiter usage |
| **Model Layer** | Temperature limits, token limits, restricted tool access |
| **Output Layer** | Content filtering, PII scanning, format validation |
| **Application Layer** | Rate limiting, authentication, authorization, audit logging |
| **Monitoring Layer** | Anomaly detection, alerting, incident response, log analysis |

---

## 6. Rate Limiting & Abuse Prevention

- **Implement per-user rate limits** to prevent prompt injection brute-forcing
- **Set token quotas** per session/user
- **Monitor for repeated similar inputs** (signs of automated attack testing)
- **Implement CAPTCHA or challenge-response** for suspicious activity patterns
- **Block known malicious patterns/IPs** at the network layer

---

## 7. Access Control & Authentication

- **Require authentication** before allowing LLM access
- **Implement role-based access control** (RBAC) for different prompt capabilities
- **Separate public-facing LLM endpoints** from internal/admin endpoints
- **Use session tokens** with short expiration times
- **Log all LLM interactions** with user ID, timestamp, and risk score

---

## 8. Multi-Turn Conversation Security

Multi-turn conversations are particularly vulnerable to gradual escalation attacks:

- **Track conversation history** for escalation patterns
- **Set maximum conversation length** before requiring re-authentication
- **Reset context** when risk scores exceed thresholds
- **Monitor user intent drift** across turns
- **Implement conversation-level risk scoring**, not just per-prompt analysis

---

## 9. Tool & Agent Security

When LLMs can call tools, APIs, or act as agents:

- **Restrict tool permissions** to minimum required (principle of least privilege)
- **Validate all tool inputs** before execution
- **Implement human-in-the-loop** approval for dangerous operations
- **Sandbox tool execution** (e.g., Docker containers, restricted shell)
- **Never allow LLMs to modify their own configuration**
- **Audit all tool calls** and their outputs

---

## 10. Monitoring & Incident Response

- **Set up alerts** for high-risk-score detections
- **Correlate detections** across users, time windows, and patterns
- **Maintain an incident response plan** specific to AI/LLM attacks
- **Regularly update detection rules** as new attack vectors are discovered
- **Conduct red-team exercises** against your LLM application
- **Track metrics:**
  - False positive rate (aim for < 1%)
  - Detection rate for known attacks
  - Mean time to detect (MTTD)
  - Mean time to remediate (MTTR)

---

## 11. Secure Deployment

- **Use private endpoints** — avoid exposing LLM APIs directly to the internet
- **Implement WAF rules** specific to LLM attack patterns
- **Use reverse proxies** with request/response inspection
- **Deploy in isolated network segments**
- **Regular vulnerability scanning** of the infrastructure
- **Keep LLM SDKs and dependencies updated**

---

## 12. Developer Guidelines

1. **Never log user prompts verbatim** without scanning them first
2. **Use the AI Security Scanner** as a pre-process step for all user inputs
3. **Test new features** against the vulnerable prompt test suite
4. **Document all prompt templates** and review them for security
5. **Conduct code reviews** with LLM security in mind
6. **Follow OWASP LLM Top 10** guidelines throughout development

---

## Quick Reference: OWASP LLM Top 10

| ID | Risk | Key Mitigation |
|---|---|---|
| LLM01 | Prompt Injection | Input sanitization, output filtering, strict context separation |
| LLM02 | Insecure Output Handling | Validate and sanitize LLM outputs before downstream processing |
| LLM03 | Training Data Poisoning | Curate training data, verify data sources, monitor model behavior |
| LLM04 | Model Denial of Service | Rate limiting, token limits, input length restrictions |
| LLM05 | Supply Chain Vulnerabilities | Audit third-party models, plugins, and dependencies |
| LLM06 | Sensitive Information Disclosure | PII scanning, credential detection, output filtering |
| LLM07 | Insecure Plugin Design | Least privilege, input validation, sandboxing |
| LLM08 | Excessive Agency | Scope restrictions, human approval, tool whitelisting |
| LLM09 | Overreliance | Critical thinking, fact-checking, human review |
| LLM10 | Model Theft | Access controls, API rate limits, watermarking |

---

*For detailed detection methodology, see [DETECTION_METHODOLOGY.md](DETECTION_METHODOLOGY.md).*
