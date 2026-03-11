#!/usr/bin/env python3
"""passlint - Password strength analyzer and policy checker.

Single-file, zero-dependency CLI.
"""

import sys
import argparse
import re
import math
import string
import hashlib
from urllib.request import urlopen


def entropy(pw):
    pool = 0
    if re.search(r'[a-z]', pw): pool += 26
    if re.search(r'[A-Z]', pw): pool += 26
    if re.search(r'[0-9]', pw): pool += 10
    if re.search(r'[^a-zA-Z0-9]', pw): pool += 32
    return len(pw) * math.log2(pool) if pool else 0


def check_hibp(pw):
    """Check Have I Been Pwned (k-anonymity, only sends 5-char prefix)."""
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = urlopen(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=5)
        for line in resp.read().decode().splitlines():
            h, count = line.strip().split(":")
            if h == suffix:
                return int(count)
    except Exception:
        return -1  # couldn't check
    return 0


COMMON = {"password", "123456", "qwerty", "abc123", "letmein", "monkey", "dragon",
          "master", "admin", "welcome", "login", "princess", "shadow", "sunshine",
          "trustno1", "iloveyou", "batman", "football", "baseball", "soccer"}


def cmd_check(args):
    pw = args.password
    e = entropy(pw)
    length = len(pw)
    has_upper = bool(re.search(r'[A-Z]', pw))
    has_lower = bool(re.search(r'[a-z]', pw))
    has_digit = bool(re.search(r'[0-9]', pw))
    has_special = bool(re.search(r'[^a-zA-Z0-9]', pw))
    repeated = bool(re.search(r'(.)\1{2,}', pw))
    sequential = bool(re.search(r'(012|123|234|345|456|567|678|789|abc|bcd|cde|def)', pw.lower()))
    common = pw.lower() in COMMON

    # Score 0-100
    score = min(100, int(e * 1.5))
    if length < 8: score = min(score, 30)
    if common: score = min(score, 10)
    if repeated: score -= 10
    if sequential: score -= 10
    score = max(0, score)

    if score >= 80: grade, emoji = "Strong", "🟢"
    elif score >= 60: grade, emoji = "Good", "🟡"
    elif score >= 40: grade, emoji = "Fair", "🟠"
    else: grade, emoji = "Weak", "🔴"

    bar_len = 20
    filled = int(score / 100 * bar_len)
    bar = "█" * filled + "░" * (bar_len - filled)

    print(f"  {emoji} {grade} [{bar}] {score}/100")
    print(f"  Length:   {length}")
    print(f"  Entropy:  {e:.1f} bits")
    print(f"  Upper:    {'✓' if has_upper else '✗'}")
    print(f"  Lower:    {'✓' if has_lower else '✗'}")
    print(f"  Digits:   {'✓' if has_digit else '✗'}")
    print(f"  Special:  {'✓' if has_special else '✗'}")
    if repeated: print(f"  ⚠️  Repeated characters detected")
    if sequential: print(f"  ⚠️  Sequential pattern detected")
    if common: print(f"  ⚠️  Common password!")

    if args.hibp:
        count = check_hibp(pw)
        if count > 0:
            print(f"  💀 Found in {count:,} breaches (HIBP)")
        elif count == 0:
            print(f"  ✅ Not found in breaches (HIBP)")
        else:
            print(f"  ⚠️  Could not check HIBP")


def cmd_policy(args):
    pw = args.password
    min_len = args.min_length
    issues = []
    if len(pw) < min_len: issues.append(f"Too short ({len(pw)}/{min_len})")
    if args.upper and not re.search(r'[A-Z]', pw): issues.append("Missing uppercase")
    if args.lower and not re.search(r'[a-z]', pw): issues.append("Missing lowercase")
    if args.digit and not re.search(r'[0-9]', pw): issues.append("Missing digit")
    if args.special and not re.search(r'[^a-zA-Z0-9]', pw): issues.append("Missing special char")
    if issues:
        print(f"  ✗ FAIL")
        for i in issues: print(f"    - {i}")
        return 1
    print(f"  ✓ PASS (meets all requirements)")


def main():
    p = argparse.ArgumentParser(prog="passlint", description="Password strength analyzer")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("check", aliases=["c"], help="Check password strength")
    s.add_argument("password")
    s.add_argument("--hibp", action="store_true", help="Check Have I Been Pwned")
    s = sub.add_parser("policy", help="Check against policy")
    s.add_argument("password")
    s.add_argument("-l", "--min-length", type=int, default=8)
    s.add_argument("--upper", action="store_true")
    s.add_argument("--lower", action="store_true")
    s.add_argument("--digit", action="store_true")
    s.add_argument("--special", action="store_true")
    args = p.parse_args()
    if not args.cmd: p.print_help(); return 1
    cmds = {"check": cmd_check, "c": cmd_check, "policy": cmd_policy}
    return cmds[args.cmd](args) or 0


if __name__ == "__main__":
    sys.exit(main())
