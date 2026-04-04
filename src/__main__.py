"""Entry point for running the AI Security Scanner as a module.

Usage:
    python -m src prompt "text to scan"
    python -m src rules
"""

from __future__ import annotations

from src.cli import main

if __name__ == "__main__":
    main()
