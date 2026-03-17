// Universal SSL Pinning Bypass
// Waits for Java VM to be ready before injecting

setTimeout(function() {
    Java.perform(function() {

        console.log("[*] MobilePwn SSL Bypass loaded");

        // -------------------------
        // Bypass 1 - TrustManager
        // -------------------------
        try {
            var TrustManager = Java.registerClass({
                name: "com.mobilepwn.TrustManager",
                implements: [Java.use("javax.net.ssl.X509TrustManager")],
                methods: {
                    checkClientTrusted: function(chain, authType) {},
                    checkServerTrusted: function(chain, authType) {},
                    getAcceptedIssuers: function() { return []; }
                }
            });

            var SSLContext = Java.use("javax.net.ssl.SSLContext");
            var TrustManagerArray = Java.array(
                "javax.net.ssl.TrustManager",
                [TrustManager.$new()]
            );

            var sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, TrustManagerArray, null);
            SSLContext.getDefault.implementation = function() {
                return sslContext;
            };
            console.log("[+] TrustManager bypass applied");
        } catch(e) {
            console.log("[-] TrustManager bypass failed: " + e);
        }

        // -------------------------
        // Bypass 2 - OkHttp
        // -------------------------
        try {
            var CertificatePinner = Java.use("okhttp3.CertificatePinner");
            CertificatePinner.check.overload(
                "java.lang.String",
                "java.util.List"
            ).implementation = function(hostname, certs) {
                console.log("[+] OkHttp pinning bypassed for: " + hostname);
                return;
            };
            console.log("[+] OkHttp CertificatePinner bypass applied");
        } catch(e) {
            console.log("[-] OkHttp bypass failed: " + e);
        }

        // -------------------------
        // Bypass 3 - HostnameVerifier
        // -------------------------
        try {
            var HostnameVerifier = Java.registerClass({
                name: "com.mobilepwn.HostnameVerifier",
                implements: [Java.use("javax.net.ssl.HostnameVerifier")],
                methods: {
                    verify: function(hostname, session) {
                        console.log("[+] HostnameVerifier bypassed for: " + hostname);
                        return true;
                    }
                }
            });

            var HttpsURLConnection = Java.use("javax.net.ssl.HttpsURLConnection");
            HttpsURLConnection.setDefaultHostnameVerifier(HostnameVerifier.$new());
            console.log("[+] HostnameVerifier bypass applied");
        } catch(e) {
            console.log("[-] HostnameVerifier bypass failed: " + e);
        }

        console.log("[*] SSL bypass complete");
    });
}, 2000);