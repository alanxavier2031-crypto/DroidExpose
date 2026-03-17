from fpdf import FPDF, XPos, YPos
from datetime import datetime
import os


# -------------------------
# Color scheme
# -------------------------
COLORS = {
    "CRITICAL": (220, 50, 50),
    "HIGH":     (230, 100, 30),
    "MEDIUM":   (230, 180, 0),
    "LOW":      (50, 150, 50),
    "INFO":     (100, 100, 200),
}


class PentestReport(FPDF):

    def header(self):
        self.set_fill_color(20, 20, 20)
        self.rect(0, 0, 210, 25, 'F')
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 14)
        self.set_xy(10, 8)
        self.cell(0, 10, "MobilePwn - Mobile Penetration Test Report",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_text_color(0, 0, 0)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 10, f"Page {self.page_no()} | Confidential | MobilePwn Framework", align="C")

    def cover_page(self, target_package, api_url, risk_level, total_findings):
        self.add_page()

        # Title block
        self.set_fill_color(20, 20, 20)
        self.rect(0, 30, 210, 60, 'F')

        self.set_xy(0, 45)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 24)
        self.cell(0, 12, "MOBILE PENETRATION",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
        self.cell(0, 12, "TEST REPORT",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")

        # Risk badge
        color = COLORS.get(risk_level, (100, 100, 100))
        self.set_fill_color(*color)
        self.set_xy(75, 100)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 14)
        self.cell(60, 12, f"RISK: {risk_level}", align="C", fill=True,
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        # Details
        self.set_text_color(0, 0, 0)
        self.set_font("Helvetica", "", 11)
        self.set_xy(30, 125)

        details = [
            ("Target Package", target_package),
            ("API Endpoint",   api_url),
            ("Date",           datetime.now().strftime("%Y-%m-%d %H:%M")),
            ("Total Findings", str(total_findings)),
            ("Prepared By",    "MobilePwn Framework"),
        ]

        for label, value in details:
            self.set_font("Helvetica", "B", 11)
            self.cell(55, 9, f"{label}:",
                      new_x=XPos.RIGHT, new_y=YPos.TOP)
            self.set_font("Helvetica", "", 11)
            self.cell(0, 9, value,
                      new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.set_x(30)

    def section_title(self, title):
        self.ln(6)
        self.set_fill_color(20, 20, 20)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 12)
        self.cell(0, 9, f"  {title}",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
        self.set_text_color(0, 0, 0)
        self.ln(3)

    def executive_summary(self, findings, target_package, api_url):
        self.add_page()
        self.section_title("1. EXECUTIVE SUMMARY")

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

        self.set_font("Helvetica", "", 11)
        summary = (
            f"A penetration test was conducted against the mobile application "
            f"'{target_package}' and its API backend at '{api_url}'. "
            f"The assessment identified {len(findings)} security vulnerabilities "
            f"across static analysis, dynamic analysis, and API security testing. "
            f"Immediate remediation is recommended for all Critical and High findings."
        )
        self.multi_cell(0, 7, summary)
        self.ln(5)

        # Findings count table
        self.section_title("Findings Summary")
        self.set_font("Helvetica", "B", 11)
        self.set_fill_color(240, 240, 240)
        self.cell(95, 9, "Severity", border=1, fill=True,
                  new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(95, 9, "Count", border=1, fill=True,
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        for severity, count in counts.items():
            if count > 0:
                color = COLORS.get(severity, (200, 200, 200))
                self.set_fill_color(*color)
                self.set_text_color(255, 255, 255)
                self.set_font("Helvetica", "B", 11)
                self.cell(95, 9, severity, border=1, fill=True,
                          new_x=XPos.RIGHT, new_y=YPos.TOP)
                self.set_fill_color(245, 245, 245)
                self.set_text_color(0, 0, 0)
                self.set_font("Helvetica", "", 11)
                self.cell(95, 9, str(count), border=1, fill=True,
                          new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def findings_section(self, findings):
        self.add_page()
        self.section_title("2. DETAILED FINDINGS")

        for i, finding in enumerate(findings, 1):
            severity = finding["severity"]
            color = COLORS.get(severity, (100, 100, 100))

            # Finding header
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.set_font("Helvetica", "B", 11)
            self.cell(
                0, 9,
                f"  [{severity}] Finding {i}: {finding['vulnerability']}",
                new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True
            )
            self.set_text_color(0, 0, 0)
            self.ln(2)

            rows = [
                ("Description", finding.get("detail", "N/A")),
                ("Evidence",    finding.get("evidence", "N/A")),
                ("OWASP",       finding.get("owasp", "N/A")),
                ("Fix",         finding.get("fix", "Review and remediate this vulnerability")),
            ]

            for label, value in rows:
                self.set_font("Helvetica", "B", 10)
                self.set_fill_color(240, 240, 240)
                self.cell(35, 8, f"  {label}", border=1, fill=True,
                          new_x=XPos.RIGHT, new_y=YPos.TOP)
                self.set_font("Helvetica", "", 10)
                self.set_fill_color(255, 255, 255)
                # Clean value — remove non-latin characters
                clean_value = str(value)[:300].encode("latin-1", errors="replace").decode("latin-1")
                self.multi_cell(0, 8, clean_value, border=1)
                self.ln(1)

            self.ln(4)

    def remediation_section(self, findings):
        self.add_page()
        self.section_title("3. REMEDIATION RECOMMENDATIONS")

        self.set_font("Helvetica", "", 11)
        self.multi_cell(0, 7,
            "The following remediation steps are recommended based on findings. "
            "Critical and High severity issues should be addressed immediately "
            "before the application is deployed to production."
        )
        self.ln(4)

        fixes = {
            "IDOR - Broken Object Level Authorization": (
                "Implement server-side ownership validation. Always verify that "
                "the requesting user owns or has permission to access the requested resource."
            ),
            "Mass Assignment - Privilege Escalation": (
                "Use an allowlist of fields that can be updated by users. "
                "Never allow users to update sensitive fields like role, admin, or permissions."
            ),
            "Sensitive Data Exposure": (
                "Never return sensitive fields like SSN, passwords, or financial data "
                "in API responses unless absolutely necessary. Use field filtering."
            ),
            "No Rate Limiting - Brute Force Possible": (
                "Implement rate limiting on all authentication endpoints. "
                "Use tools like Flask-Limiter. Block IPs after repeated failures."
            ),
            "JWT Weak Secret - Token Forgery": (
                "Use a cryptographically strong random secret of at least 32 bytes. "
                "Consider using RS256 asymmetric signing instead of HS256."
            ),
        }

        for vuln, fix in fixes.items():
            self.set_font("Helvetica", "B", 11)
            self.set_fill_color(240, 240, 240)
            self.cell(0, 8, f"  {vuln}",
                      new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
            self.set_font("Helvetica", "", 10)
            self.multi_cell(0, 7, f"  - {fix}")
            self.ln(3)

    def owasp_section(self, findings):
        self.add_page()
        self.section_title("4. OWASP API TOP 10 MAPPING")

        self.set_font("Helvetica", "B", 10)
        self.set_fill_color(240, 240, 240)
        self.cell(80, 9, "Vulnerability", border=1, fill=True,
                  new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(70, 9, "OWASP Category", border=1, fill=True,
                  new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.cell(40, 9, "Severity", border=1, fill=True,
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        for f in findings:
            severity = f["severity"]
            color = COLORS.get(severity, (200, 200, 200))
            self.set_font("Helvetica", "", 9)
            self.set_fill_color(255, 255, 255)
            self.set_text_color(0, 0, 0)
            self.cell(80, 8, str(f["vulnerability"])[:40], border=1,
                      new_x=XPos.RIGHT, new_y=YPos.TOP)
            self.cell(70, 8, str(f.get("owasp", "N/A"))[:35], border=1,
                      new_x=XPos.RIGHT, new_y=YPos.TOP)
            self.set_fill_color(*color)
            self.set_text_color(255, 255, 255)
            self.set_font("Helvetica", "B", 9)
            self.cell(40, 8, severity, border=1, fill=True,
                      new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            self.set_text_color(0, 0, 0)


def generate_report(findings, target_package, api_url, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)

    # Add OWASP mapping to findings
    OWASP_MAP = {
        "IDOR - Broken Object Level Authorization":       "API1 - Broken Object Level Authorization",
        "Broken Authentication - Invalid Token Accepted": "API2 - Broken Authentication",
        "Broken Authentication - No Token Required":      "API2 - Broken Authentication",
        "Broken Authentication - No Auth on Delete":      "API2 - Broken Authentication",
        "Mass Assignment - Privilege Escalation":         "API3 - Broken Object Property Level Auth",
        "Sensitive Data Exposure":                        "API3 - Excessive Data Exposure",
        "No Rate Limiting - Brute Force Possible":        "API4 - Unrestricted Resource Consumption",
        "JWT Weak Secret - Token Forgery":                "API2 - Broken Authentication",
    }

    for f in findings:
        f["owasp"] = OWASP_MAP.get(f["vulnerability"], "OWASP Mobile Top 10")

    # Calculate overall risk
    severities = [f["severity"] for f in findings]
    if "CRITICAL" in severities:
        risk_level = "CRITICAL"
    elif "HIGH" in severities:
        risk_level = "HIGH"
    elif "MEDIUM" in severities:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Generate PDF
    pdf = PentestReport()
    pdf.set_auto_page_break(auto=True, margin=20)

    pdf.cover_page(target_package, api_url, risk_level, len(findings))
    pdf.executive_summary(findings, target_package, api_url)
    pdf.findings_section(findings)
    pdf.remediation_section(findings)
    pdf.owasp_section(findings)

    # Save
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"pentest_report_{target_package}_{timestamp}.pdf"
    filepath = os.path.join(output_dir, filename)
    pdf.output(filepath)

    print(f"\n[+] Report generated: {filepath}")
    return filepath


if __name__ == "__main__":
    sample_findings = [
        {
            "vulnerability": "IDOR - Broken Object Level Authorization",
            "severity": "CRITICAL",
            "detail": "Alice (user_id=2) accessed user_id=1 without authorization",
            "evidence": "GET /api/user/1 returned admin@matrix.com SSN:123-45-6789"
        },
        {
            "vulnerability": "Mass Assignment - Privilege Escalation",
            "severity": "HIGH",
            "detail": "User can update their own role to admin via API",
            "evidence": "POST /api/user/2/update with role=admin, role is now admin"
        },
        {
            "vulnerability": "Sensitive Data Exposure",
            "severity": "HIGH",
            "detail": "API response contains sensitive fields: SSN, balance",
            "evidence": "GET /api/user/2 returned ssn:987-65-4321, balance:1500"
        },
        {
            "vulnerability": "No Rate Limiting - Brute Force Possible",
            "severity": "MEDIUM",
            "detail": "Login endpoint has no rate limiting",
            "evidence": "20/20 rapid requests all returned 200 OK"
        },
        {
            "vulnerability": "JWT Weak Secret - Token Forgery",
            "severity": "CRITICAL",
            "detail": "JWT secret is weak and guessable",
            "evidence": "Forged admin token accepted, got Welcome to admin panel"
        },
    ]

    generate_report(
        findings=sample_findings,
        target_package="com.alan.matrix",
        api_url="http://127.0.0.1:5000"
    )