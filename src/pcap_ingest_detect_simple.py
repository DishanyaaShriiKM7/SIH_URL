import csv
import re
from urllib.parse import unquote

DETECTION_RULES = {
    "SQLi": [r"(\%27.*--)|('.*--)|(\bUNION\s+SELECT\b)|(\bDROP\s+TABLE\b)|(\bSELECT\b.*\bFROM\b)|(\sOR\s1=1)"],
    "XSS": [r"<[sS][cC][rR][iI][pP][tT][^>]*>|on\w+=|alert\(|document\.|eval\("],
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

def detect_attack(text):
    if not text or not isinstance(text, str):
        return ""
    s = unquote(text)
    hits = []
    for attack_type, patterns in DETECTION_RULES.items():
        for p in patterns:
            if re.search(p, s, flags=re.IGNORECASE):
                hits.append(attack_type)
                break
    result = ";".join(hits) if hits else ""
    print(f"Text: {text[:50]}... -> Detected: {result}")  # Debug print
    return result

in_csv = "datasets/csic_dataset.csv"
out_csv = "datasets/detected_from_pcap.csv"

row_count = 0
with open(in_csv, 'r', encoding='utf-8') as infile, open(out_csv, 'w', newline='', encoding='utf-8') as outfile:
    reader = csv.DictReader(infile)
    fieldnames = reader.fieldnames + ['detected']
    writer = csv.DictWriter(outfile, fieldnames=fieldnames)
    writer.writeheader()
    for row in reader:
        row_count += 1
        detected = detect_attack(row.get('URI', '')) or detect_attack(row.get('GET-Query', '')) or detect_attack(row.get('POST-Data', ''))
        row['detected'] = detected
        writer.writerow(row)
print(f"Wrote {row_count} rows to {out_csv}")
