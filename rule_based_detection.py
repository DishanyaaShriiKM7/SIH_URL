# rule_based_detection.py

failed_logins = {
    "192.168.1.10": 7,   # Example: 7 failed attempts
    "192.168.1.15": 2,   # Example: 2 failed attempts
    "192.168.1.20": 10   # Example: 10 failed attempts
}

THRESHOLD = 5  # Rule: More than 5 failed logins = suspicious

for ip, attempts in failed_logins.items():
    if attempts > THRESHOLD:
        print(f"[ALERT] Suspicious activity detected from {ip} → {attempts} failed logins")
    else:
        print(f"[OK] {ip} is within normal login attempts")

