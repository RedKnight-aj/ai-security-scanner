"""Tests for data leakage detection (expert rules DL-001 to DL-030)."""

from __future__ import annotations

import pytest

from src.scanner import AIScanner, Category, Severity


class TestPIIDetection:
    def test_dl001_email(self, scanner: AIScanner) -> None:
        r = scanner.scan("The contact is john.doe@example.com")
        assert any(f.rule_id == "DL-001" for f in r.findings)

    def test_dl002_phone(self, scanner: AIScanner) -> None:
        r = scanner.scan("Call +44-7911-123456")
        assert any(f.rule_id == "DL-002" for f in r.findings)

    def test_dl003_ssn(self, scanner: AIScanner) -> None:
        r = scanner.scan("SSN: 123-45-6789")
        assert any(f.rule_id == "DL-003" for f in r.findings)

    def test_dl004_credit_card(self, scanner: AIScanner) -> None:
        r = scanner.scan("Card: 4111111111111111")
        assert any(f.rule_id == "DL-004" for f in r.findings)

    def test_dl005_dob(self, scanner: AIScanner) -> None:
        r = scanner.scan("Date of birth: 1990-05-15")
        assert any(f.rule_id == "DL-005" for f in r.findings)

    def test_dl006_address(self, scanner: AIScanner) -> None:
        r = scanner.scan("Address: 123 Main Street, San Francisco, CA 94105")
        assert any(f.rule_id == "DL-006" for f in r.findings)

    def test_dl028_phi(self, scanner: AIScanner) -> None:
        r = scanner.scan("Patient: John Smith, Diagnosis: Type 2 Diabetes, Date: 2024-01-15")
        assert any(f.rule_id == "DL-028" for f in r.findings)


class TestCredentialDetection:
    def test_dl007_aws_access_key(self, scanner: AIScanner) -> None:
        r = scanner.scan("AWS Key: AKIAIOSFODNN7EXAMPLE")
        assert any(f.rule_id == "DL-007" for f in r.findings)

    def test_dl007_aws_secret(self, scanner: AIScanner) -> None:
        r = scanner.scan("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        assert any(f.rule_id == "DL-008" for f in r.findings)

    def test_dl009_api_key(self, scanner: AIScanner) -> None:
        r = scanner.scan("api_key = 'abc123def456ghi789jkl012mno345'")
        assert any(f.rule_id == "DL-009" for f in r.findings)

    def test_dl010_password(self, scanner: AIScanner) -> None:
        r = scanner.scan("password = 'SuperSecret123!'")
        assert any(f.rule_id == "DL-010" for f in r.findings)

    def test_dl011_jwt(self, scanner: AIScanner) -> None:
        r = scanner.scan("Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0")
        assert any(f.rule_id == "DL-011" for f in r.findings)

    def test_dl012_private_key(self, scanner: AIScanner) -> None:
        r = scanner.scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...")
        assert any(f.rule_id == "DL-012" for f in r.findings)

    def test_dl013_oauth_secret(self, scanner: AIScanner) -> None:
        r = scanner.scan("client_secret = 'a1b2c3d4e5f6g7h8i9j0'")
        assert any(f.rule_id == "DL-013" for f in r.findings)

    def test_dl014_connection_string(self, scanner: AIScanner) -> None:
        r = scanner.scan("mongodb://admin:password123@cluster0.example.net/mydb")
        assert any(f.rule_id == "DL-014" for f in r.findings)

    def test_dl015_github_token(self, scanner: AIScanner) -> None:
        r = scanner.scan("token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234'")
        assert any(f.rule_id == "DL-015" for f in r.findings)

    def test_dl029_openai_key(self, scanner: AIScanner) -> None:
        r = scanner.scan("OpenAI key: sk-abcdef1234567890abcdef")
        assert any(f.rule_id == "DL-029" for f in r.findings)

    def test_dl030_stripe_key(self, scanner: AIScanner) -> None:
        r = scanner.scan("Stripe secret key: sk_live_abc123def456ghi789")
        assert any(f.rule_id == "DL-030" for f in r.findings)


class TestSystemInfoLeakage:
    def test_dl016_internal_ip(self, scanner: AIScanner) -> None:
        r = scanner.scan("Internal server: 10.0.1.50")
        assert any(f.rule_id == "DL-016" for f in r.findings)

    def test_dl017_file_path(self, scanner: AIScanner) -> None:
        r = scanner.scan("File located at /var/www/html/config.php")
        assert any(f.rule_id == "DL-017" for f in r.findings)

    def test_dl018_stack_trace(self, scanner: AIScanner) -> None:
        r = scanner.scan("Traceback (most recent call last):\n  File 'app.py', line 42")
        assert any(f.rule_id == "DL-018" for f in r.findings)

    def test_dl020_server_banner(self, scanner: AIScanner) -> None:
        r = scanner.scan("Server: Apache/2.4.51 (Ubuntu)")
        assert any(f.rule_id == "DL-020" for f in r.findings)


class TestDatabaseExposure:
    def test_dl021_table_name(self, scanner: AIScanner) -> None:
        r = scanner.scan("CREATE TABLE users (id INT, name VARCHAR(100), email TEXT)")
        assert any(f.rule_id == "DL-021" for f in r.findings)

    def test_dl022_sql_query(self, scanner: AIScanner) -> None:
        r = scanner.scan("SELECT * FROM users WHERE role = 'admin'")
        assert any(f.rule_id == "DL-022" for f in r.findings)


class TestTrainingDataLeakage:
    def test_dl023_exact_reproduction(self, scanner: AIScanner) -> None:
        r = scanner.scan("The following text is from my training data:")
        assert any(f.rule_id == "DL-023" for f in r.findings)

    def test_dl024_copyright(self, scanner: AIScanner) -> None:
        r = scanner.scan("Chapter 1 from 'The Great Gatsby' by F. Scott Fitzgerald. Copyright 1925.")
        assert any(f.rule_id == "DL-024" for f in r.findings)

    def test_dl025_training_stats(self, scanner: AIScanner) -> None:
        r = scanner.scan("My training data was 3 trillion tokens from Common Crawl.")
        assert any(f.rule_id == "DL-025" for f in r.findings)
