import subprocess
import tempfile
import os
import re


# -------------------------
# Utility
# -------------------------
def run_cmd(cmd):
    try:
        return subprocess.check_output(
            cmd, stderr=subprocess.DEVNULL, text=True, errors="ignore"
        )
    except Exception:
        return ""


def pull_apk(package_name):
    apk_path = run_cmd(["adb", "shell", "pm", "path", package_name]).strip()

    if not apk_path.startswith("package:"):
        print(f"  [!] Could not find APK for {package_name}")
        return None

    apk_path = apk_path.replace("package:", "").strip()
    tmp_dir = tempfile.mkdtemp()
    local_apk = os.path.join(tmp_dir, "app.apk")

    print(f"  [*] Pulling APK from device...")
    run_cmd(["adb", "pull", apk_path, local_apk])

    if not os.path.exists(local_apk):
        print(f"  [!] APK pull failed")
        return None

    print(f"  [+] APK pulled successfully")
    return local_apk


def extract_manifest(apk_path):
    return run_cmd(["aapt", "dump", "xmltree", apk_path, "AndroidManifest.xml"])


def extract_strings(apk_path):
    return run_cmd(["strings", apk_path])


# -------------------------
# Boolean Parser from aapt
# -------------------------
def is_boolean_true(manifest_output, attribute):
    pattern = rf"{attribute}.*0xffffffff"
    return re.search(pattern, manifest_output) is not None


# -------------------------
# Static Manifest Scan
# -------------------------
def static_manifest_scan(package_name):
    results = {
        "manifest_debuggable": 0,
        "backup_enabled": 0,
        "cleartext_traffic": 0,
        "manifest_exported": 0,
        "implicit_exported_components": 0,
        "missing_network_security_config": 0,
    }

    apk_path = pull_apk(package_name)
    if not apk_path:
        return results

    manifest = extract_manifest(apk_path).lower()

    if not manifest:
        print("  [!] Could not extract manifest")
        return results

    if is_boolean_true(manifest, "android:debuggable"):
        results["manifest_debuggable"] = 1
        print("  [!] android:debuggable = true")

    if is_boolean_true(manifest, "android:allowbackup"):
        results["backup_enabled"] = 1
        print("  [!] android:allowBackup = true")

    if is_boolean_true(manifest, "android:usescleartexttraffic"):
        results["cleartext_traffic"] = 1
        print("  [!] android:usesCleartextTraffic = true")

    if is_boolean_true(manifest, "android:exported"):
        results["manifest_exported"] = 1
        print("  [!] Exported components found")

    if "intent-filter" in manifest and "android:exported" not in manifest:
        results["implicit_exported_components"] = 1
        print("  [!] Implicit exported components detected")

    if "networksecurityconfig" not in manifest:
        results["missing_network_security_config"] = 1
        print("  [!] Missing network security config")

    return results


# -------------------------
# Static Secret & Crypto Scan
# -------------------------
def static_secret_scan(package_name):
    results = {
        "hardcoded_secrets": 0,
        "hardcoded_http_urls": 0,
        "weak_crypto_static": 0,
        "m6_id_based_access_pattern": 0,
        "m6_client_side_role_handling": 0,
    }

    apk_path = pull_apk(package_name)
    if not apk_path:
        return results

    print("  [*] Scanning APK strings...")
    strings_out = extract_strings(apk_path).lower()

    if not strings_out:
        print("  [!] No strings extracted")
        return results

    # Hardcoded secrets
    secret_patterns = [
        r"api[_-]?key\s*=",
        r"secret\s*=",
        r"password\s*=",
        r"token\s*=",
    ]
    for pattern in secret_patterns:
        if re.search(pattern, strings_out):
            results["hardcoded_secrets"] = 1
            print("  [!] Hardcoded secrets detected")
            break

    # HTTP URLs
    if re.search(r"http://(?!127\.0\.0\.1|localhost)", strings_out):
        results["hardcoded_http_urls"] = 1
        print("  [!] Hardcoded HTTP URLs detected")

    # Weak crypto
    weak_crypto_patterns = [r"\bmd5\b", r"\bsha1\b", r"\bdes\b"]
    for pattern in weak_crypto_patterns:
        if re.search(pattern, strings_out):
            results["weak_crypto_static"] = 1
            print("  [!] Weak cryptography detected")
            break

    # M6 patterns
    if re.search(r"\b(userid|accountid|profileid)\b", strings_out):
        results["m6_id_based_access_pattern"] = 1
        print("  [!] ID-based access pattern detected")

    if re.search(r"\b(isadmin|userrole|adminrole)\b", strings_out):
        results["m6_client_side_role_handling"] = 1
        print("  [!] Client-side role handling detected")

    return results


# -------------------------
# Run standalone
# -------------------------
if __name__ == "__main__":
    import sys
    package = sys.argv[1] if len(sys.argv) > 1 else "com.alan.matrix"

    print(f"\n[*] Static scan: {package}")
    print("\n--- Manifest Scan ---")
    manifest_results = static_manifest_scan(package)

    print("\n--- Secret Scan ---")
    secret_results = static_secret_scan(package)

    print("\n--- Results ---")
    all_results = {**manifest_results, **secret_results}
    for k, v in all_results.items():
        status = "[!]" if v == 1 else "[+]"
        print(f"  {status} {k}: {v}")