import frida
import sys
import os
import time


def get_device():
    try:
        return frida.get_usb_device(timeout=10)
    except Exception as e:
        print(f"  [!] Device not found: {e}")
        return None


def load_script(script_path):
    if not os.path.exists(script_path):
        print(f"  [!] Script not found: {script_path}")
        return None
    with open(script_path, "r") as f:
        return f.read()


def on_message(message, data):
    if message["type"] == "send":
        print(f"  [Frida] {message['payload']}")
    elif message["type"] == "error":
        if "Java" not in str(message.get("stack", "")):
            print(f"  [Frida Error] {message['stack']}")


def bypass_ssl_pinning(package_name):
    print(f"\n[*] Attaching Frida to {package_name}...")

    device = get_device()
    if not device:
        return False

    script_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "frida_scripts",
        "ssl_bypass.js"
    )

    script_code = load_script(script_path)
    if not script_code:
        return False

    try:
        session = device.attach(package_name)
        print(f"  [+] Attached to running process")

    except frida.ProcessNotFoundError:
        print(f"  [*] App not running, spawning...")
        try:
            pid = device.spawn([package_name])
            session = device.attach(pid)
            time.sleep(1)
            device.resume(pid)
            time.sleep(2)
            print(f"  [+] App spawned and attached (PID: {pid})")
        except Exception as e:
            print(f"  [!] Failed to spawn app: {e}")
            return False

    except Exception as e:
        print(f"  [!] Failed to attach: {e}")
        return False

    try:
        script = session.create_script(script_code)
        script.on("message", on_message)
        script.load()
        time.sleep(2)
        print(f"  [+] SSL bypass script injected")
        return True

    except Exception as e:
        print(f"  [!] Script injection failed: {e}")
        return False


def run_crypto_monitor(package_name, duration=10):
    print(f"\n[*] Monitoring crypto operations in {package_name}...")

    device = get_device()
    if not device:
        return []

    crypto_findings = []

    crypto_script = """
    setTimeout(function() {
    Java.perform(function() {

        try {
            var MessageDigest = Java.use("java.security.MessageDigest");
            MessageDigest.getInstance.overload("java.lang.String").implementation = function(algo) {
                send("[CRYPTO] MessageDigest.getInstance: " + algo);
                if (algo.toLowerCase() === "md5" || algo.toLowerCase() === "sha1") {
                    send("[WEAK CRYPTO] Weak algorithm detected: " + algo);
                }
                return this.getInstance(algo);
            };
        } catch(e) {
            send("[-] MessageDigest hook failed: " + e);
        }

        try {
            var Cipher = Java.use("javax.crypto.Cipher");
            Cipher.getInstance.overload("java.lang.String").implementation = function(transformation) {
                send("[CRYPTO] Cipher.getInstance: " + transformation);
                if (transformation.toLowerCase().includes("des") ||
                    transformation.toLowerCase().includes("ecb")) {
                    send("[WEAK CRYPTO] Weak cipher detected: " + transformation);
                }
                return this.getInstance(transformation);
            };
        } catch(e) {
            send("[-] Cipher hook failed: " + e);
        }

        try {
            var Log = Java.use("android.util.Log");
            Log.d.overload("java.lang.String", "java.lang.String").implementation = function(tag, msg) {
                if (msg.toLowerCase().includes("password") ||
                    msg.toLowerCase().includes("token") ||
                    msg.toLowerCase().includes("secret") ||
                    msg.toLowerCase().includes("key") ||
                    msg.toLowerCase().includes("hash")) {
                    send("[INSECURE LOG] Tag: " + tag + " | Message: " + msg);
                }
                return this.d(tag, msg);
            };
        } catch(e) {
            send("[-] Log hook failed: " + e);
        }

        send("[*] Crypto monitor active - interact with the app now");
    });
    }, 2000);
    """

    try:
        try:
            session = device.attach(package_name)
            print(f"  [+] Attached to running process")
        except frida.ProcessNotFoundError:
            print(f"  [*] Spawning app...")
            pid = device.spawn([package_name])
            session = device.attach(pid)
            time.sleep(1)
            device.resume(pid)
            time.sleep(2)
            print(f"  [+] App spawned (PID: {pid})")

        script = session.create_script(crypto_script)

        def collect_message(message, data):
            if message["type"] == "send":
                payload = message["payload"]
                print(f"  [Frida] {payload}")
                if "WEAK CRYPTO" in payload:
                    crypto_findings.append({
                        "vulnerability": "Weak Cryptography (Runtime)",
                        "severity": "HIGH",
                        "detail": payload,
                        "evidence": f"Frida hook detected at runtime: {payload}"
                    })
                if "INSECURE LOG" in payload:
                    crypto_findings.append({
                        "vulnerability": "Insecure Logging",
                        "severity": "HIGH",
                        "detail": "Sensitive data found in application logs",
                        "evidence": payload
                    })
            elif message["type"] == "error":
                if "Java" not in str(message.get("stack", "")):
                    print(f"  [Frida Error] {message['stack']}")

        script.on("message", collect_message)
        script.load()

        print(f"  [*] Monitoring for {duration} seconds...")
        print(f"  [*] Interact with the app on the emulator now...")
        time.sleep(duration)

    except Exception as e:
        print(f"  [!] Crypto monitor error: {e}")

    return crypto_findings


if __name__ == "__main__":
    package = sys.argv[1] if len(sys.argv) > 1 else "com.alan.matrix"

    print("\n[*] MobilePwn - Frida Hook Engine")
    print(f"[*] Target: {package}")

    # SSL bypass
    success = bypass_ssl_pinning(package)
    if success:
        print("\n[+] SSL pinning bypass successful")
        print("[*] You can now intercept traffic with Burp Suite")
    else:
        print("\n[-] SSL bypass failed or not needed")

    # Crypto monitor
    findings = run_crypto_monitor(package, duration=10)

    if findings:
        print(f"\n[!] Found {len(findings)} runtime findings:")
        for f in findings:
            print(f"  [{f['severity']}] {f['vulnerability']}")
    else:
        print("\n[+] No runtime crypto issues detected")