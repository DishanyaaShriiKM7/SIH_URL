# url_rule_detection.py
import re

# Define some malicious patterns (basic rule-based signatures)
RULES = {
    "SQL Injection": re.compile(r"('|\"|;|\b(OR|AND)\b|\b(SELECT|INSERT|DROP|UPDATE|DELETE)\b)", re.IGNORECASE),
    "XSS Attack": re.compile(r"(<script>|</script>|onerror=|onload=|javascript:)", re.IGNORECASE),
    "Command Injection": re.compile(r"(\b(cat|ls|whoami|pwd|rm|wget|curl)\b)", re.IGNORECASE),
    "Path Traversal": re.compile(r"(\.\./|\.\.\\)", re.IGNORECASE),
}

# Sample URLs (you can replace these later with real input or from a file)
URLS = [
    "https://example.com/login?username=admin'--",
    "https://example.com/profile?user=<script>alert(1)</script>",
    "https://example.com/view?file=../../etc/passwd",
    "https://example.com/search?q=normal+search",
]

def detect_attack(url):
    """Check URL against rule-based patterns."""
    findings = []
    for attack_type, pattern in RULES.items():
        if pattern.search(url):
            findings.append(attack_type)
    return findings

# Run detection on each URL
for url in URLS:
    detections = detect_attack(url)
    if detections:
        print(f"[ALERT] {url} → Detected: {', '.join(detections)}")
    else:
        print(f"[OK] {url} → No suspicious activity")
