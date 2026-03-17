\# DroidXpose 🔍



\*\*Android + API Mobile Penetration Testing Framework\*\*



DroidXpose is a semi-automated mobile penetration testing framework that combines Android static analysis, Frida-based dynamic instrumentation, and automated API security testing into a single pipeline — generating a professional PDF report at the end.



---



\## Features



\- \*\*Static APK Analysis\*\* — Pulls and analyzes APK from connected device using aapt and strings

\- \*\*API Security Testing\*\* — Automatically finds and exploits OWASP API Top 10 vulnerabilities

\- \*\*Frida Dynamic Instrumentation\*\* — SSL pinning bypass and runtime crypto monitoring

\- \*\*OWASP Mapping\*\* — Maps findings to OWASP Mobile Top 10 and API Top 10

\- \*\*PDF Report Generation\*\* — Professional pentest report with findings, evidence, and remediation



---



\## Vulnerabilities Detected



\### Android Static

\- Debuggable build

\- Backup enabled

\- Cleartext traffic allowed

\- Exported components

\- Missing network security config

\- Hardcoded secrets and API keys

\- Weak cryptography (MD5, SHA1, DES)



\### API Security

\- IDOR — Broken Object Level Authorization

\- Broken Authentication

\- Mass Assignment — Privilege Escalation

\- Sensitive Data Exposure (SSN, PII)

\- No Rate Limiting — Brute Force

\- JWT Weak Secret — Token Forgery



---



\## Project Structure

```

DroidXpose/

├── droidxpose.py          # Main orchestrator

├── static\_scan.py         # Android APK static analysis

├── api\_tester.py          # Automated API exploitation

├── frida\_hooks.py         # Frida dynamic instrumentation

├── report\_gen.py          # PDF report generation

├── owasp\_mapping.py       # OWASP Top 10 mapping

├── frida\_scripts/

│   └── ssl\_bypass.js      # SSL pinning bypass script

└── target\_api/

&nbsp;   └── app.py             # Vulnerable Flask API target

```



---



\## Requirements

```bash

pip install frida-tools requests fpdf2 pandas scikit-learn joblib flask flask-jwt-extended

```



Also required:

\- Android SDK Platform Tools (adb, aapt)

\- Android Emulator or real device

\- Python 3.8+



---



\## Usage



\### Full scan (device connected):

```bash

python droidxpose.py --package com.target.app --api http://192.168.1.10:5000

```



\### API only (no device):

```bash

python droidxpose.py --package com.target.app --api http://192.168.1.10:5000 --skip-static

```



\### Frida SSL bypass + crypto monitor:

```bash

python frida\_hooks.py com.target.app

```



---



\## Sample Output

```

╔══════════════════════════════════════════════════╗

║       DroidXpose - Mobile Pentest Framework      ║

║       Android + API Security Testing             ║

╚══════════════════════════════════════════════════╝



Phase 1 -- Static Analysis

&nbsp; \[!] \[HIGH] Debuggable Build

&nbsp; \[!] \[HIGH] Exported Components

&nbsp; \[!] \[HIGH] Weak Cryptography (Static)



Phase 2 -- API Security Testing

&nbsp; \[CRITICAL] IDOR - Broken Object Level Authorization

&nbsp; \[CRITICAL] JWT Weak Secret - Token Forgery

&nbsp; \[HIGH] Mass Assignment - Privilege Escalation

&nbsp; \[HIGH] Sensitive Data Exposure

&nbsp; \[MEDIUM] No Rate Limiting



Phase 3 -- Report Generated

&nbsp; reports/pentest\_report\_com.target.app.pdf



Total Findings : 10

CRITICAL   : 3

HIGH       : 5

MEDIUM     : 2

```



---



\## Target Application



Includes a deliberately vulnerable Android app (Matrix) and Flask API backend for demonstration purposes.



Built-in vulnerabilities:

\- IDOR, Mass Assignment, Broken Auth

\- Weak JWT, No Rate Limiting

\- MD5 hashing, Insecure Logging

\- Exported Activities, Cleartext Traffic



---



\## Disclaimer



This tool is for educational purposes and authorized security testing only. Do not use against applications you do not own or have explicit permission to test.



---



\## Author



Alan Xavier — Mobile Security Researcher

GitHub: https://github.com/alanxavier2031-crypto

