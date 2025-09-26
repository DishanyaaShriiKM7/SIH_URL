import csv
import re
from urllib.parse import urlparse, unquote

DETECTION_RULES = {
    "SQLi": [r"(\%27)|(')|(--)|(\%23)|(#)|(\bUNION\b)|(\bSELECT\b)|(\sOR\s)|(=)"],
    "XSS": [r"<script\b", r"onerror=", r"onload=", r"alert\("],
    "DirTraversal": [r"\.\./|\.\.\\\\|/\.\./|/etc/passwd|/windows/win\.ini"],
    "CmdInjection": [r";\s*cat\s+|\|\s*cat\s+|&\s*whoami"],
    "SSRF": [r"http://127\.0\.0\.1|http://localhost|169\.254\."],
    "Typosquatting": [r"\.com\.com|\.org\.org"],
    "LFI_RFI": [r"\.\./etc/passwd|\.\./windows/win.ini|http://[\w\.]*/etc/passwd"],
    "CredentialStuffing": [r"username=\w+&password=\w+"],
    "HTTPParamPollution": [r"\?.*=\w+&\w+="],
    "XXE": [r"<!ENTITY\b"],
    "WebShell": [r"cmd\.jsp|backdoor\.asp"]
}

def detect_attack(uri):
    if not uri:
        return []
    s = unquote(uri or "")
    hits = []
    for attack_type, patterns in DETECTION_RULES.items():
        for p in patterns:
            if re.search(p, s, flags=re.IGNORECASE):
                hits.append(attack_type)
                break
    return hits

# Paths relative to src directory (corrected to absolute paths)
files = [
    ('/home/kali/http_attack_detection/datasets/Web-Application-Attack-Datasets/OriginalDataSets/csic_2010/normalTrafficTraining.txt', 'Normal'),
    ('/home/kali/http_attack_detection/datasets/Web-Application-Attack-Datasets/OriginalDataSets/csic_2010/normalTrafficTest.txt', 'Normal'),
    ('/home/kali/http_attack_detection/datasets/Web-Application-Attack-Datasets/OriginalDataSets/csic_2010/anomalousTrafficTest.txt', 'Anomalous')
]
rows = []
for filename, label in files:
    try:
        with open(filename, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()[:2000]  # Sample 2000 lines per file
        for line in lines:
            if line.startswith('GET ') or line.startswith('POST '):
                parts = line.split(' ', 2)
                method = parts[0]
                uri = parts[1] if len(parts) > 1 else ''
                detected = detect_attack(uri)
                rows.append({'method': method, 'uri': uri, 'label': label, 'detected': ';'.join(detected)})
    except FileNotFoundError:
        print(f"Warning: {filename} not found, skipping.")

# Write to CSV in datasets folder
with open('../datasets/csic_dataset.csv', 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=['method', 'uri', 'label', 'detected'])
    writer.writeheader()
    writer.writerows(rows)
print(f"Processed {len(rows)} rows to ../datasets/csic_dataset.csv")
