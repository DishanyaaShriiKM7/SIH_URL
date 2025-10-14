#!/usr/bin/env python3
# url_rule_detection_interactive.py
import re
import sys
from pathlib import Path

RULES = {
    "SQL Injection": re.compile(r"('|\"|;|\b(OR|AND)\b|\b(SELECT|INSERT|DROP|UPDATE|DELETE)\b)", re.IGNORECASE),
    "XSS Attack": re.compile(r"(<script>|</script>|onerror=|onload=|javascript:)", re.IGNORECASE),
    "Command Injection": re.compile(r"(\b(cat|ls|whoami|pwd|rm|wget|curl)\b)", re.IGNORECASE),
    "Path Traversal": re.compile(r"(\.\./|\.\.\\)", re.IGNORECASE),
}

def detect_attack(url: str):
    findings = []
    for attack_type, pattern in RULES.items():
        if pattern.search(url):
            findings.append(attack_type)
    return findings

def check_single():
    try:
        while True:
            url = input("\nPaste URL or input to check (or type 'exit' to quit):\n> ").strip()
            if not url:
                print("No input — try again.")
                continue
            if url.lower() in ("exit", "quit"):
                print("Exiting.")
                break
            findings = detect_attack(url)
            if findings:
                print(f"[ALERT] Detected: {', '.join(findings)}")
            else:
                print("[OK] No suspicious activity.")
    except (KeyboardInterrupt, EOFError):
        print("\nBye.")

def check_file(path):
    p = Path(path)
    if not p.exists():
        print("File not found:", path)
        return
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for i, line in enumerate(fh, start=1):
            url = line.strip()
            if not url:
                continue
            findings = detect_attack(url)
            if findings:
                print(f"[{i}] [ALERT] {url} → {', '.join(findings)}")
            else:
                print(f"[{i}] [OK] {url}")

def print_help():
    print("Usage:")
    print("  python3 url_rule_detection_interactive.py     -> interactive paste mode")
    print("  python3 url_rule_detection_interactive.py file.txt  -> check every line in file.txt")

if __name__ == "__main__":
    if len(sys.argv) == 2:
        check_file(sys.argv[1])
    elif len(sys.argv) > 2:
        print_help()
    else:
        check_single()
