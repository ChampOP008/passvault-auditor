#!/usr/bin/env python3
"""PassVault Enterprise CLI & Password Entropy Auditor.

Audits credentials against Shannon pool entropy, GPU crack-time estimation
(10B guesses/sec), common breach dictionaries, keyboard sequence checks, and
SOC2 / PCI-DSS 4.0 / NIST 800-63B compliance policies.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import secrets
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Literal

PolicyName = Literal["soc2", "pci", "nist"]

COMMON_BREACHED = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop", "123321",
    "mustang", "1234567890", "admin", "admin123", "password123", "welcome",
    "iloveyou", "pass@123", "root123",
}

EFF_WORDLIST = (
    "cloud", "harbor", "vertex", "cipher", "photon", "granite", "beacon", "timber",
    "quartz", "nebula", "falcon", "cobalt", "orbit", "meadow", "summit", "velvet",
)

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+"
SEQUENCE_PATTERN = re.compile(r"(012|123|234|345|456|567|678|789|qwe|asd|zxc)", re.IGNORECASE)
REPEAT_PATTERN = re.compile(r"(.)\1{2,}")


@dataclass(frozen=True)
class RuleCheck:
    label: str
    passed: bool


@dataclass(frozen=True)
class PasswordAuditResult:
    score: int
    entropy_bits: int
    crack_time: str
    verdict: str
    in_breach_list: bool
    compliance: Dict[str, bool]
    rules: List[RuleCheck]


def format_crack_time(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 sec)"
    if seconds < 60:
        return f"{round(seconds)} seconds"
    if seconds < 3600:
        return f"{round(seconds / 60)} minutes"
    if seconds < 86400:
        return f"{round(seconds / 3600)} hours"
    if seconds < 31_536_000:
        return f"{round(seconds / 86400)} days"
    years = seconds / 31_536_000
    if years < 1000:
        return f"{round(years)} years"
    if years < 1e6:
        return f"{years / 1000:.1f}k years"
    if years < 1e9:
        return f"{years / 1e6:.1f}M years"
    return "Centuries (1B+ years)"


def analyze_password(password: str) -> PasswordAuditResult:
    """Calculate password strength score, Shannon pool entropy, and policy compliance."""
    lower = password.lower()
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", password))
    has_min_len = len(password) >= 12
    no_repeat_seq = not REPEAT_PATTERN.search(password) and not SEQUENCE_PATTERN.search(password)
    in_breach_list = lower in COMMON_BREACHED

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32

    entropy_bits = round(len(password) * math.log2(pool)) if password and pool else 0
    effective_entropy = min(12, entropy_bits) if in_breach_list else entropy_bits
    guesses_per_sec = 1e10
    crack_seconds = (2 ** max(0, effective_entropy - 1)) / guesses_per_sec if effective_entropy > 0 else 0.0

    score = 0
    if len(password) >= 8:
        score += 15
    if has_min_len:
        score += 20
    if has_lower and has_upper:
        score += 20
    if has_digit:
        score += 15
    if has_symbol:
        score += 20
    if no_repeat_seq and password:
        score += 10
    if in_breach_list:
        score = min(score, 10)

    if not password:
        verdict = "Empty"
    elif in_breach_list:
        verdict = "Compromised (Breached)"
    elif score >= 85:
        verdict = "Enterprise Strong"
    elif score >= 60:
        verdict = "Moderate"
    else:
        verdict = "Weak"

    compliance = {
        "nist": len(password) >= 12 and not in_breach_list,
        "pci": len(password) >= 12 and score >= 80,
        "soc2": score >= 85,
    }

    rules = [
        RuleCheck("At least 12 characters", has_min_len),
        RuleCheck("Uppercase & lowercase letters", has_lower and has_upper),
        RuleCheck("Numeric digits (0-9)", has_digit),
        RuleCheck("Special symbols (!@#$...)", has_symbol),
        RuleCheck("No keyboard/repeating patterns", bool(password) and no_repeat_seq),
        RuleCheck("Not in known breach dictionary", bool(password) and not in_breach_list),
    ]

    return PasswordAuditResult(
        score=score,
        entropy_bits=effective_entropy,
        crack_time=format_crack_time(crack_seconds) if password else "—",
        verdict=verdict,
        in_breach_list=in_breach_list,
        compliance=compliance,
        rules=rules,
    )


def generate_strong_password(length: int = 16) -> str:
    """Generate a cryptographically random password via secrets.choice."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def generate_passphrase(word_count: int = 4) -> str:
    """Generate a Diceware-style passphrase using Python CSPRNG."""
    if word_count < 3:
        raise ValueError("Passphrase must contain at least 3 words.")
    words = [secrets.choice(EFF_WORDLIST) for _ in range(word_count)]
    suffix = secrets.randbelow(90) + 10
    return f"{'-'.join(words)}-{suffix}!"


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PassVault Enterprise CLI Auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    audit_cmd = sub.add_parser("audit", help="Audit a single password string")
    audit_cmd.add_argument("password", help="Candidate password to evaluate")
    audit_cmd.add_argument("--policy", choices=["soc2", "pci", "nist"], default="soc2")
    audit_cmd.add_argument("--json", action="store_true", help="Emit JSON output")

    batch_cmd = sub.add_parser("batch", help="Audit newline-delimited passwords from a file")
    batch_cmd.add_argument("file", type=Path, help="Path to file with candidate passwords")

    gen_cmd = sub.add_parser("generate", help="Generate strong CSPRNG credential")
    gen_cmd.add_argument("--mode", choices=["password", "passphrase"], default="password")
    gen_cmd.add_argument("--length", type=int, default=16)

    args = parser.parse_args(argv)

    if args.command == "audit":
        result = analyze_password(args.password)
        if args.json:
            print(json.dumps(asdict(result), indent=2))
        else:
            status = "PASS" if result.compliance[args.policy] else "FAIL"
            print(f"Verdict     : {result.verdict} ({result.score}/100)")
            print(f"Entropy     : {result.entropy_bits} bits (Crack time: {result.crack_time})")
            print(f"Policy ({args.policy.upper()}): {status}")
            for rule in result.rules:
                mark = "[OK]" if rule.passed else "[!!]"
                print(f"  {mark} {rule.label}")
        return 0 if result.compliance[args.policy] else 2

    if args.command == "batch":
        lines = [ln.strip() for ln in args.file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        summary = [asdict(analyze_password(line)) for line in lines]
        print(json.dumps({"count": len(summary), "results": summary}, indent=2))
        return 0

    if args.command == "generate":
        secret = (
            generate_passphrase()
            if args.mode == "passphrase"
            else generate_strong_password(args.length)
        )
        print(secret)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
