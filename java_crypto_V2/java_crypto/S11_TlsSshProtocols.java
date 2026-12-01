package com.acme.cryptoscan;

/*
 * Scenario s11 - tls_ssh_protocols
 * Edge-gateway protocol hardening: TLS versions, IANA and OpenSSL cipher-suite names, named groups [COMMENT]
 * and signature schemes, SSH algorithm lists, IPsec / Kerberos / Wi-Fi / mobile / PGP / Noise / [COMMENT]
 * Signal / JOSE / COSE / DNSSEC / DKIM / SAML / WebAuthn / PKCE identifiers in server config objects,
 * allow and deny lists, enums and runtime negotiation code. Log lines only carry text.
 */

import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;

import org.apache.sshd.common.cipher.BuiltinCiphers; // [USED]
import org.apache.sshd.common.kex.BuiltinDHFactories; // [USED]
import org.apache.sshd.common.mac.BuiltinMacs; // [USED]
import org.apache.sshd.common.signature.BuiltinSignatures; // [USED]
import org.apache.sshd.server.SshServer;

public final class S11_TlsSshProtocols {

    private static final Logger LOG = Logger.getLogger("edge-gateway");

    // ---- TLS protocol versions ---------------------------------------------------- // [COMMENT]
    static final String[] ENABLED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"}; // [USED]
    static final String[] DISABLED_PROTOCOLS = {"SSLv2Hello", "SSLv3", "TLSv1", "TLSv1.1"}; // [USED]
    static final String DATAGRAM_PROTOCOL = "DTLSv1.2"; // [USED]

    enum TlsVersion {
        SSL_2("SSLv2"), SSL_3("SSLv3"), TLS_1_0("TLSv1"), TLS_1_1("TLSv1.1"), TLS_1_2("TLSv1.2"), TLS_1_3("TLSv1.3"); // [USED]

        final String jsseName;

        TlsVersion(String jsseName) { this.jsseName = jsseName; }

        boolean deprecated() { return ordinal() < TLS_1_2.ordinal(); } // [USED]
    }

    // ---- cipher suites ------------------------------------------------------------
    static final List<String> PREFERRED_SUITES = List.of(
            "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256", // [USED]
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", // [USED]
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_PSK_WITH_AES_128_GCM_SHA256" // [USED]
    );
    static final List<String> DENIED_SUITES = List.of(
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_MD5", "TLS_NULL_WITH_NULL_NULL", // [USED]
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_DH_anon_WITH_AES_256_CBC_SHA" // [USED]
    );
    static final List<String> REGIONAL_SUITES = List.of("TLS_SM4_GCM_SM3", "TLS_SM4_CCM_SM3", "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L"); // [UNUSED]

    static final String OPENSSL_CIPHER_STRING = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-SHA:HIGH:!aNULL:!MD5:!RC4"; // [USED]
    static final List<String> OPENSSL_LEGACY_NAMES = List.of("DES-CBC3-SHA", "RC4-MD5", "NULL-SHA", "EXP-RC4-MD5", "AES128-SHA"); // [UNUSED]

    // ---- groups and signature schemes ------------------------------------------------
    static final String[] NAMED_GROUPS = {"X25519MLKEM768", "x25519", "secp256r1", "secp384r1", "x448", "ffdhe2048", "ffdhe3072"}; // [USED]
    static final String[] SIGNATURE_SCHEMES = {"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pss_pss_sha384", "ed25519", "ed448", "ecdsa_secp384r1_sha384"}; // [USED]
    static final String[] LEGACY_SCHEMES = {"rsa_pkcs1_sha1", "ecdsa_sha1", "rsa_pkcs1_md5"}; // [UNUSED]

    private S11_TlsSshProtocols() {}

    static SSLServerSocket hardenedServerSocket(int port) throws Exception { // [USED]
        SSLContext ctx = SSLContext.getInstance("TLSv1.3"); // [USED]
        ctx.init(null, null, new java.security.SecureRandom()); // [USED]
        SSLServerSocketFactory factory = ctx.getServerSocketFactory(); // [USED]
        SSLServerSocket socket = (SSLServerSocket) factory.createServerSocket(port); // [USED]
        socket.setEnabledProtocols(ENABLED_PROTOCOLS); // [USED]
        socket.setEnabledCipherSuites(PREFERRED_SUITES.toArray(new String[0])); // [USED]
        SSLParameters params = socket.getSSLParameters(); // [USED]
        params.setNamedGroups(NAMED_GROUPS); // [USED]
        params.setSignatureSchemes(SIGNATURE_SCHEMES); // [USED]
        params.setUseCipherSuitesOrder(true);
        socket.setSSLParameters(params); // [USED]
        LOG.info("listening with TLS 1.3 / AES-256-GCM preferred"); // [COMMENT]
        return socket;
    }

    static SSLEngine negotiate(SSLContext ctx, List<String> clientOffer) { // [USED]
        SSLEngine engine = ctx.createSSLEngine(); // [USED]
        List<String> agreed = new ArrayList<>();
        for (String suite : clientOffer) {
            if (PREFERRED_SUITES.contains(suite) && !DENIED_SUITES.contains(suite)) { // [USED]
                agreed.add(suite);
            }
        }
        if (agreed.isEmpty()) {
            throw new IllegalStateException("no mutual suite; client offered only RC4/3DES/NULL suites"); // [COMMENT]
        }
        engine.setEnabledCipherSuites(agreed.toArray(new String[0])); // [USED]
        engine.setEnabledProtocols(new String[]{TlsVersion.TLS_1_3.jsseName, TlsVersion.TLS_1_2.jsseName}); // [USED]
        return engine;
    }

    static SSLContext datagram() throws Exception { // [USED]
        return SSLContext.getInstance(DATAGRAM_PROTOCOL); // [USED]
    }

    static void jvmWideHardening() { // [USED]
        Security.setProperty("jdk.tls.disabledAlgorithms", "SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL"); // [USED]
        Security.setProperty("jdk.certpath.disabledAlgorithms", "MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024"); // [USED]
        System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1,ffdhe2048"); // [USED]
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3,TLSv1.2"); // [USED]
        System.setProperty("https.cipherSuites", "TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256"); // [USED]
    }

    static SslContextBuilder nettyServer(java.io.File cert, java.io.File key) { // [USED]
        return SslContextBuilder.forServer(cert, key) // [USED]
                .sslProvider(SslProvider.OPENSSL)
                .protocols("TLSv1.3", "TLSv1.2") // [USED]
                .ciphers(PREFERRED_SUITES); // [USED]
    }

    // ---- SSH -------------------------------------------------------------------------- // [COMMENT]
    static SshServer sshServer() { // [USED]
        SshServer sshd = SshServer.setUpDefaultServer(); // [USED]
        sshd.setCipherFactories(List.of(BuiltinCiphers.aes256gcm, BuiltinCiphers.cc20p1305_openssh, BuiltinCiphers.aes256ctr)); // [USED]
        sshd.setMacFactories(List.of(BuiltinMacs.hmacsha256etm, BuiltinMacs.hmacsha512etm, BuiltinMacs.hmacsha256)); // [USED]
        sshd.setSignatureFactories(List.of(BuiltinSignatures.ed25519, BuiltinSignatures.rsaSHA512, BuiltinSignatures.nistp256)); // [USED]
        List<Object> kex = List.of(BuiltinDHFactories.curve25519, BuiltinDHFactories.dhg14_256, BuiltinDHFactories.ecdhp256); // [USED]
        List<Object> refusedKex = List.of(BuiltinDHFactories.dhg1, BuiltinDHFactories.dhg14); // [UNUSED]
        List<Object> refusedCiphers = List.of(BuiltinCiphers.tripledescbc, BuiltinCiphers.arcfour256, BuiltinCiphers.aes128cbc); // [UNUSED]
        List<Object> refusedMacs = List.of(BuiltinMacs.hmacmd5, BuiltinMacs.hmacsha1); // [UNUSED]
        List<Object> refusedSigs = List.of(BuiltinSignatures.dsa, BuiltinSignatures.rsa); // [UNUSED]
        return sshd;
    }

    static Session sshClient(String host) throws Exception { // [USED]
        Session session = new JSch().getSession("deploy", host, 22); // [USED]
        session.setConfig("kex", "sntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256"); // [USED]
        session.setConfig("cipher.s2c", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr"); // [USED]
        session.setConfig("cipher.c2s", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr"); // [USED]
        session.setConfig("mac.s2c", "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com"); // [USED]
        session.setConfig("server_host_key", "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256"); // [USED]
        session.setConfig("PubkeyAcceptedAlgorithms", "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"); // [USED]
        String refused = "ssh-rsa,ssh-dss,3des-cbc,arcfour,hmac-md5,diffie-hellman-group1-sha1"; // [UNUSED]
        return session;
    }

    // ---- other protocol tables -------------------------------------------------------------
    static final Map<String, String> IPSEC_PROPOSALS = Map.of(
            "ike-modern", "aes256gcm16-prfsha384-ecp384", // [USED]
            "esp-modern", "aes128gcm16-prfsha256-ecp256", // [USED]
            "ike-compat", "aes256-sha256-modp2048", // [USED]
            "ike-legacy", "3des-md5-modp1024" // [UNUSED]
    );
    static final String KRB5_ENCTYPES = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha256-128 camellia256-cts-cmac"; // [USED]
    static final String KRB5_WEAK = "rc4-hmac des-cbc-md5 des3-cbc-sha1"; // [UNUSED]
    static final Map<String, String> WIFI = Map.of("pairwise", "CCMP GCMP-256", "key_mgmt", "SAE WPA-PSK", "legacy", "WEP TKIP"); // [USED]
    static final List<String> MOBILE_AIR_INTERFACE = List.of("A5/1", "A5/3-KASUMI", "SNOW3G", "ZUC", "Milenage"); // [UNUSED]
    static final Map<String, String> PGP_PREFS = Map.of("key", "ed25519/cv25519", "legacy-key", "RSA4096", "cipher", "AES256 CAMELLIA256 CAST5 IDEA", "digest", "SHA512 SHA256"); // [USED]
    static final String NOISE_PATTERN = "Noise_IK_25519_ChaChaPoly_BLAKE2s"; // [USED]
    static final List<String> SIGNAL = List.of("X3DH", "Double Ratchet", "XEdDSA"); // [UNUSED]
    static final List<String> JWS_ALLOW = List.of("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "ES256K", "PS256", "PS384", "PS512", "EdDSA"); // [USED]
    static final List<String> JWS_DENY = List.of("none"); // [USED]
    static final Map<String, String> JWE = Map.of("alg", "RSA-OAEP-256 A256KW ECDH-ES+A128KW dir PBES2-HS256+A128KW", "enc", "A128CBC-HS256 A256GCM XC20P"); // [USED]
    static final Map<Integer, String> COSE_ALGS = Map.of(-7, "ES256", -8, "EdDSA", -257, "RS256", -35, "ES384"); // [USED]
    static final List<String> DNSSEC = List.of("RSASHA256", "ECDSAP256SHA256", "ED25519", "RSASHA1"); // [USED]
    static final Map<String, String> DKIM = Map.of("a", "rsa-sha256", "a-next", "ed25519-sha256"); // [USED]
    static final Map<String, String> XMLDSIG = Map.of("modern", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "legacy", "http://www.w3.org/2000/09/xmldsig#rsa-sha1"); // [USED]
    static final String HTTP_SIG_ALG = "hmac-sha256"; // [USED]
    static final String PKCE_METHOD = "S256"; // [USED]
    static final List<Integer> WEBAUTHN_PUB_KEY_CRED_PARAMS = List.of(-7, -257, -8); // [USED]

    static String negotiateProtocolStack(String profile) { // [USED]
        StringBuilder sb = new StringBuilder();
        sb.append(IPSEC_PROPOSALS.get(profile.equals("fips") ? "ike-compat" : "ike-modern")); // [USED]
        sb.append('|').append(IPSEC_PROPOSALS.get("esp-modern")); // [USED]
        sb.append('|').append(KRB5_ENCTYPES); // [USED]
        sb.append('|').append(WIFI.get("pairwise")).append('|').append(WIFI.get("key_mgmt")); // [USED]
        sb.append('|').append(PGP_PREFS.get("key")).append('|').append(PGP_PREFS.get("cipher")).append('|').append(PGP_PREFS.get("digest")); // [USED]
        sb.append('|').append(NOISE_PATTERN).append('|').append(HTTP_SIG_ALG).append('|').append(PKCE_METHOD); // [USED]
        sb.append('|').append(String.join(",", JWS_ALLOW)).append('|').append(JWE.get("alg")).append('|').append(JWE.get("enc")); // [USED]
        sb.append('|').append(COSE_ALGS.get(-7)).append('|').append(DNSSEC.get(1)).append('|').append(DKIM.get("a")).append('|').append(XMLDSIG.get("modern")); // [USED]
        for (int param : WEBAUTHN_PUB_KEY_CRED_PARAMS) sb.append(COSE_ALGS.get(param)); // [USED]
        return sb.toString();
    }

    static boolean jwsAlgAllowed(String alg) { // [USED]
        if (JWS_DENY.contains(alg)) { // [USED]
            LOG.warning("rejected token with alg=none"); // [COMMENT]
            return false;
        }
        return JWS_ALLOW.contains(alg); // [USED]
    }

    public static void main(String[] args) throws Exception {
        jvmWideHardening(); // [USED]
        SSLServerSocket s = hardenedServerSocket(8443); // [USED]
        SSLEngine e = negotiate(SSLContext.getDefault(), List.of("TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_RC4_128_MD5")); // [USED]
        System.out.println(s.getLocalPort() + e.getEnabledCipherSuites().length + datagram().getProtocol()); // [USED]
        System.out.println(sshServer().getPort() + sshClient("bastion.internal").getHost()); // [USED]
        System.out.println(negotiateProtocolStack("default") + jwsAlgAllowed("ES256") + jwsAlgAllowed("none")); // [USED]
        for (TlsVersion v : TlsVersion.values()) System.out.println(v.jsseName + " deprecated=" + v.deprecated()); // [USED]
        System.out.println(OPENSSL_CIPHER_STRING.split(":").length + DENIED_SUITES.size()); // [USED]
    }
}
