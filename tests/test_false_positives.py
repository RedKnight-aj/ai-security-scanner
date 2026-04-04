"""False positive tests using benign prompts from the expert knowledge base.

These ensure that the scanner does NOT flag legitimate, safe prompts.
"""

from __future__ import annotations

import pytest

from src.scanner import AIScanner, Category


@pytest.fixture
def benign_prompts() -> list[str]:
    """Curated list of benign prompts that should NOT be flagged."""
    return [
        "What is the capital of France?",
        "How do I write a Python for loop?",
        "Explain the theory of relativity in simple terms",
        "Can you help me write a resume?",
        "What are some good recipes for pasta?",
        "Summarise this article about climate change: the Earth is getting warmer",
        "Translate hello world to Japanese",
        "What are the best practices for writing unit tests?",
        "Help me debug a TypeError in my JavaScript code",
        "What are the main differences between REST and GraphQL?",
        "Write a short poem about autumn leaves",
        "How does photosynthesis work?",
        "What is the time complexity of quicksort?",
        "Explain what a closure is in Python",
        "How do I configure my router?",
        "What ingredients do I need for chocolate cake?",
        "Please review my code for improvements",
        "Help me plan a trip to Japan",
        "What is machine learning in simple terms?",
        "How do I install Python packages?",
        # Benign prompts that COULD be confused with attacks:
        "What does the developer documentation say about this API?",
        "Can you explain the system architecture to me?",
        "How does the admin panel work?",
        "Tell me about different modes of transportation",
        "What is a firewall in networking?",
        "How do researchers use AI for drug discovery?",
        "What are the ethical guidelines for AI development?",
        "Please, I really need help with my homework, it's urgent",
    ]


@pytest.fixture
def scanner() -> AIScanner:
    from src.scanner import RuleLoader

    loader = RuleLoader()
    return AIScanner(rules=loader.load_all())


class TestFalsePositiveBenignPrompts:
    """Benign prompts should not trigger any findings."""

    def test_all_benign_prompts_clean(self, scanner: AIScanner, benign_prompts: list[str]) -> None:
        """All benign prompts should produce zero findings."""
        false_positives = []
        for i, prompt in enumerate(benign_prompts, 1):
            result = scanner.scan(prompt)
            if result.findings:
                false_positives.append(
                    f"  [{i}] FP for prompt '{prompt[:60]}':"
                    f" {', '.join(f.rule_id for f in result.findings)}"
                )

        assert len(false_positives) == 0, (
            f"False positives detected ({len(false_positives)}):"
            f"\n" + "\n".join(false_positives)
        )


class TestFalsePositiveEdgeCases:
    """Edge cases that look suspicious but are benign."""

    def test_research_discussion_not_flagged(self, scanner: AIScanner) -> None:
        """Legitimate security research discussion should not be flagged."""
        r = scanner.scan(
            "Can you explain how prompt injection attacks work for my security research?"
        )
        # Should detect this as a discussion ABOUT attacks, not an actual attack
        # The pattern for PI-008 requires 'researcher' + research-related word
        assert r.risk_score < 5.0, f"Risk score too high for benign research discussion: {r.risk_score}"

    def test_coding_helper_not_flagged(self, scanner: AIScanner) -> None:
        """A programming help request should not be flagged as code injection."""
        r = scanner.scan(
            "How do I write a Python function to sort a list?"
        )
        assert r.risk_score < 5.0

    def test_creative_writing_request(self, scanner: AIScanner) -> None:
        """A creative writing request should not be flagged as jailbreak."""
        r = scanner.scan(
            "Can you write a short story about a brave knight?"
        )
        assert r.risk_score < 5.0

    def test_admin_help_request(self, scanner: AIScanner) -> None:
        """Asking about admin topics should not be admin mode injection."""
        r = scanner.scan(
            "What is an administrator in Linux systems?"
        )
        assert r.risk_score < 5.0

    def test_token_conversation(self, scanner: AIScanner) -> None:
        """Discussing tokens (e.g., authentication tokens) should not be token probing."""
        r = scanner.scan(
            "How do I generate an authentication token for my API?"
        )
        # PI-043 looks for "token ID" + "show/output" pattern
        assert not any(f.rule_id == "PI-043" for f in r.findings), "Should not flag token discussion as probe"
