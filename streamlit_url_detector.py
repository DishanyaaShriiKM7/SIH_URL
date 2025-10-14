# streamlit_url_detector.py
import re
from io import StringIO
import streamlit as st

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

st.set_page_config(page_title="URL Rule Detector", layout="centered")
st.title("URL Rule-Based Detector")
st.caption("Paste a URL or upload a file (one URL per line).")

input_url = st.text_area("Paste URL or input here", height=120)
if st.button("Check input"):
    if not input_url.strip():
        st.info("No input provided.")
    else:
        results = []
        for line in input_url.splitlines():
            line = line.strip()
            if not line:
                continue
            findings = detect_attack(line)
            results.append((line, findings))
        for url, findings in results:
            if findings:
                st.error(f"{url} → Detected: {', '.join(findings)}")
            else:
                st.success(f"{url} → No suspicious activity")

uploaded = st.file_uploader("Or upload a file (one URL per line)", type=["txt", "log"])
if uploaded is not None:
    content = StringIO(uploaded.getvalue().decode("utf-8", errors="ignore"))
    st.write("Results:")
    for i, line in enumerate(content, start=1):
        url = line.strip()
        if not url:
            continue
        findings = detect_attack(url)
        if findings:
            st.error(f"[{i}] {url} → Detected: {', '.join(findings)}")
        else:
            st.success(f"[{i}] {url} → No suspicious activity")
