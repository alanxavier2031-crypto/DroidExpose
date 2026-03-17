import argparse
import sys
from datetime import datetime

from api_tester import (
    test_idor,
    test_broken_auth,
    test_missing_auth_delete,
    test_mass_assignment,
    test_sensitive_data,
    test_rate_limiting,
    test_jwt_weak_secret,
    print_summary,
    findings,
    BASE_URL
)
from report_gen import generate_report


# -------------------------
# Banner
# -------------------------
def print_banner():
    print("""
╔══════════════════════════════════════════════════╗
║       DroidXpose - Mobile Pentest Framework      ║
║       Android + API Security Testing             ║
║       github.com/alan/droidxpose                ║
╚══════════════════════════════════════════════════╝
    """)


# -------------------------
# Static Analysis Phase
# -------------------------
def run_static_scan(package):
    print("\n" + "="*50)
    print("  Phase 1 -- Static Analysis")
    print("="*50)

    static_findings = []

    try:
        from static_scan import static_manifest_scan, static_secret_scan

        print(f"\n[*] Pulling APK for {package}...")
        manifest_results = static_manifest_scan(package)
        secret_results   = static_secret_scan(package)

        all_results = {**manifest_results, **secret_results}

        STATIC_MAP = {
            "manifest_debuggable": {
                "vulnerability": "Debuggable Build",
                "severity": "HIGH",
                "detail": "Application is set as debuggable in the manifest",
                "evidence": "android:debuggable=true found in AndroidManifest.xml"
            },
            "backup_enabled": {
                "vulnerability": "Backup Enabled",
                "severity": "MEDIUM",
                "detail": "Application data can be backed up via adb",
                "evidence": "android:allowBackup=true found in AndroidManifest.xml"
            },
            "cleartext_traffic": {
                "vulnerability": "Cleartext Traffic Allowed",
                "severity": "HIGH",
                "detail": "Application allows cleartext HTTP traffic",
                "evidence": "android:usesCleartextTraffic=true found in AndroidManifest.xml"
            },
            "manifest_exported": {
                "vulnerability": "Exported Components",
                "severity": "HIGH",
                "detail": "One or more components are explicitly exported",
                "evidence": "android:exported=true found in AndroidManifest.xml"
            },
            "missing_network_security_config": {
                "vulnerability": "Missing Network Security Config",
                "severity": "MEDIUM",
                "detail": "No network security configuration file found",
                "evidence": "networkSecurityConfig not referenced in AndroidManifest.xml"
            },
            "hardcoded_secrets": {
                "vulnerability": "Hardcoded Secrets",
                "severity": "CRITICAL",
                "detail": "Hardcoded API keys or credentials found in APK strings",
                "evidence": "Pattern match: api_key=, secret=, password=, token="
            },
            "hardcoded_http_urls": {
                "vulnerability": "Hardcoded HTTP URLs",
                "severity": "MEDIUM",
                "detail": "Insecure HTTP URLs found hardcoded in the APK",
                "evidence": "http:// URLs detected in APK strings"
            },
            "weak_crypto_static": {
                "vulnerability": "Weak Cryptography (Static)",
                "severity": "HIGH",
                "detail": "Weak cryptographic algorithms detected in APK",
                "evidence": "MD5, SHA1, or DES found in APK strings"
            },
        }

        for key, val in all_results.items():
            if val == 1 and key in STATIC_MAP:
                entry = STATIC_MAP[key]
                static_findings.append(entry)
                print(f"  [!] [{entry['severity']}] {entry['vulnerability']}")

        if not static_findings:
            print("  [+] No static issues detected")

    except Exception as e:
        print(f"  [!] Static scan error: {e}")
        print("  [*] Skipping static scan (device not connected?)")

    return static_findings


# -------------------------
# API Testing Phase
# -------------------------
def run_api_scan(api_url):
    print("\n" + "="*50)
    print("  Phase 2 -- API Security Testing")
    print("="*50)

    # Clear previous findings
    findings.clear()

    # Update BASE_URL in api_tester module
    import api_tester
    api_tester.BASE_URL = api_url

    print(f"\n[*] Target API: {api_url}")

    test_idor()
    test_broken_auth()
    test_missing_auth_delete()
    test_mass_assignment()
    test_sensitive_data()
    test_rate_limiting()
    test_jwt_weak_secret()

    return list(findings)


# -------------------------
# Report Phase
# -------------------------
def run_report(all_findings, package, api_url):
    print("\n" + "="*50)
    print("  Phase 3 -- Generating Report")
    print("="*50)

    filepath = generate_report(
        findings=all_findings,
        target_package=package,
        api_url=api_url
    )
    return filepath


# -------------------------
# Summary
# -------------------------
def print_final_summary(all_findings, report_path):
    print("\n" + "="*50)
    print("  SCAN COMPLETE - FINAL SUMMARY")
    print("="*50)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = f.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1

    print(f"\n  Total Findings : {len(all_findings)}")
    for sev, count in counts.items():
        if count > 0:
            print(f"  {sev:<10} : {count}")

    print(f"\n  Report saved to: {report_path}")
    print("="*50)


# -------------------------
# Main
# -------------------------
def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="DroidXpose - Mobile Application Penetration Testing Framework"
    )
    parser.add_argument(
        "--package", "-p",
        default="com.alan.matrix",
        help="Android package name to scan (default: com.alan.matrix)"
    )
    parser.add_argument(
        "--api", "-a",
        default="http://127.0.0.1:5000",
        help="Target API base URL (default: http://127.0.0.1:5000)"
    )
    parser.add_argument(
        "--skip-static",
        action="store_true",
        help="Skip static APK analysis (use if no device connected)"
    )

    args = parser.parse_args()

    print(f"\n[*] Target Package : {args.package}")
    print(f"[*] Target API     : {args.api}")
    print(f"[*] Started        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    all_findings = []

    # Phase 1 - Static
    if not args.skip_static:
        static_findings = run_static_scan(args.package)
        all_findings.extend(static_findings)
    else:
        print("\n[*] Skipping static analysis (--skip-static flag set)")

    # Phase 2 - API
    api_findings = run_api_scan(args.api)
    all_findings.extend(api_findings)

    # Phase 3 - Report
    report_path = run_report(all_findings, args.package, args.api)

    # Final summary
    print_final_summary(all_findings, report_path)


if __name__ == "__main__":
    main()