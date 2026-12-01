package com.acme.cryptoscan;

/*
 * Scenario s20 - permutation_matrix
 * Systematic matrix: SOURCE of the algorithm name {literal, local var, global const, map lookup, list
 * index, function return, parameter default, env var, concatenation, format} x SINK {hash, HMAC,
 * cipher, signature, KDF} x {used, unused}. Each cell is labelled "source=... sink=... status=...".
 */

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public final class S20_PermutationMatrix {

    private static final byte[] DATA = "matrix".getBytes(StandardCharsets.UTF_8);
    private static final byte[] KEY = new byte[32];

    // global constants
    static final String G_HASH = "SHA-384"; // [USED]
    static final String G_HMAC = "HmacSHA384"; // [USED]
    static final String G_CIPHER = "AES/CBC/PKCS5Padding"; // [USED]
    static final String G_SIG = "SHA384withRSA"; // [USED]
    static final String G_KDF = "PBKDF2WithHmacSHA384"; // [USED]
    static final String G_HASH_UNUSED = "SHA-224"; // [UNUSED]
    static final String G_SIG_UNUSED = "SHA224withRSA"; // [UNUSED]

    // map lookups
    static final Map<String, String> M = Map.of(
            "hash", "SHA3-256", // [USED]
            "hmac", "HmacSHA3-256", // [USED]
            "cipher", "AES/CTR/NoPadding", // [USED]
            "sig", "SHA3-256withRSA", // [USED]
            "kdf", "PBKDF2WithHmacSHA256", // [USED]
            "hash-old", "MD5", // [UNUSED]
            "cipher-old", "DES/ECB/PKCS5Padding" // [UNUSED]
    );

    // list index
    static final List<String> L = List.of(
            "SHA-512", // [USED]  index 0
            "HmacSHA512", // [USED]  index 1
            "AES/GCM/NoPadding", // [USED]  index 2
            "SHA512withRSA", // [USED]  index 3
            "PBKDF2WithHmacSHA512", // [USED]  index 4
            "RIPEMD160", // [UNUSED]  index 5 never read
            "HmacMD5" // [UNUSED]  index 6 never read
    );

    private S20_PermutationMatrix() {}

    // ---- sinks --------------------------------------------------------------------------------------
    static byte[] hash(String alg) throws Exception { return MessageDigest.getInstance(alg).digest(DATA); } // [USED]

    static byte[] hmac(String alg) throws Exception { // [USED]
        Mac m = Mac.getInstance(alg); // [USED]
        m.init(new SecretKeySpec(KEY, alg)); // [USED]
        return m.doFinal(DATA); // [USED]
    }

    static byte[] cipher(String transformation) throws Exception {
        Cipher c = Cipher.getInstance(transformation); // [USED]
        if (transformation.contains("GCM")) { // [USED]
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
        } else {
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new javax.crypto.spec.IvParameterSpec(new byte[16])); // [USED]
        }
        return c.doFinal(DATA); // [USED]
    }

    static byte[] sign(String alg) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // [USED]
        kpg.initialize(2048); // [USED]
        Signature s = Signature.getInstance(alg); // [USED]
        s.initSign(kpg.generateKeyPair().getPrivate()); // [USED]
        s.update(DATA); // [USED]
        return s.sign(); // [USED]
    }

    static byte[] kdf(String alg) throws Exception { // [USED]
        return SecretKeyFactory.getInstance(alg).generateSecret(new PBEKeySpec("pw".toCharArray(), KEY, 1000, 256)).getEncoded(); // [USED]
    }

    // ---- cells ---------------------------------------------------------------------------------------
    static int literalCells() throws Exception {
        int n = 0;
        n += hash("SHA-256").length; // source=literal sink=hash status=used [USED]
        n += hmac("HmacSHA256").length; // source=literal sink=hmac status=used [USED]
        n += cipher("AES/GCM/NoPadding").length; // source=literal sink=cipher status=used [USED]
        n += sign("SHA256withRSA").length; // source=literal sink=signature status=used [USED]
        n += kdf("PBKDF2WithHmacSHA1").length; // source=literal sink=kdf status=used [USED]
        String unusedLiteralHash = "SHA-1"; // source=literal sink=hash status=unused [UNUSED]
        String unusedLiteralCipher = "Blowfish/CBC/PKCS5Padding"; // source=literal sink=cipher status=unused [UNUSED]
        return n;
    }

    static int localVarCells() throws Exception {
        int n = 0;
        String h = "SHA-512/256"; // source=localvar sink=hash status=used [USED]
        String m = "HmacSHA512/256"; // source=localvar sink=hmac status=used [USED]
        String c = "AES/CFB/NoPadding"; // source=localvar sink=cipher status=used [USED]
        String s = "SHA512/256withRSA"; // source=localvar sink=signature status=used [USED]
        String k = "PBKDF2WithHmacSHA224"; // source=localvar sink=kdf status=used [USED]
        String unusedSig = "MD5withRSA"; // source=localvar sink=signature status=unused [UNUSED]
        String unusedKdf = "PBKDF2WithHmacSHA3-512"; // source=localvar sink=kdf status=unused [UNUSED]
        n += hash(h).length + hmac(m).length + cipher(c).length + sign(s).length + kdf(k).length; // [USED]
        return n;
    }

    static int globalConstCells() throws Exception {
        // source=globalconst sink=hash/hmac/cipher/signature/kdf status=used
        return hash(G_HASH).length + hmac(G_HMAC).length + cipher(G_CIPHER).length + sign(G_SIG).length + kdf(G_KDF).length; // [USED]
        // G_HASH_UNUSED and G_SIG_UNUSED are source=globalconst status=unused
    }

    static int mapCells() throws Exception {
        // source=map sink=hash status=used
        int n = hash(M.get("hash")).length; // [USED]
        n += hmac(M.get("hmac")).length; // source=map sink=hmac status=used [USED]
        n += cipher(M.get("cipher")).length; // source=map sink=cipher status=used [USED]
        n += sign(M.get("sig")).length; // source=map sink=signature status=used [USED]
        n += kdf(M.get("kdf")).length; // source=map sink=kdf status=used [USED]
        return n; // "hash-old" and "cipher-old" keys are source=map status=unused
    }

    static int listIndexCells() throws Exception {
        int n = hash(L.get(0)).length; // source=list sink=hash status=used [USED]
        n += hmac(L.get(1)).length; // source=list sink=hmac status=used [USED]
        n += cipher(L.get(2)).length; // source=list sink=cipher status=used [USED]
        n += sign(L.get(3)).length; // source=list sink=signature status=used [USED]
        n += kdf(L.get(4)).length; // source=list sink=kdf status=used [USED]
        return n;
    }

    static String returnsHash() { return "SHA3-512"; } // source=function status=used [USED]
    static String returnsHmac() { return "HmacSHA3-512"; } // source=function status=used [USED]
    static String returnsCipher() { return "AES/OFB/NoPadding"; } // source=function status=used [USED]
    static String returnsSig() { return "SHA3-512withRSA"; } // source=function status=used [USED]
    static String returnsKdf() { return "PBKDF2WithHmacSHA3-256"; } // source=function status=used [USED]
    static String returnsUnusedHash() { return "SHA-0"; } // source=function status=unused [UNUSED]

    static int functionReturnCells() throws Exception {
        return hash(returnsHash()).length + hmac(returnsHmac()).length + cipher(returnsCipher()).length + sign(returnsSig()).length + kdf(returnsKdf()).length; // [USED]
    }

    // parameter defaults via overloads
    static byte[] hashDefault() throws Exception { return hash("SHA-224"); } // source=paramdefault sink=hash status=used [USED]
    static byte[] hmacDefault() throws Exception { return hmac("HmacSHA224"); } // source=paramdefault sink=hmac status=used [USED]
    static byte[] cipherDefault() throws Exception { return cipher("AES/CBC/ISO10126Padding"); } // source=paramdefault sink=cipher status=used [USED]
    static byte[] signDefault() throws Exception { return sign("SHA1withRSA"); } // source=paramdefault sink=signature status=used [USED]
    static byte[] kdfDefault() throws Exception { return kdf("PBKDF2WithHmacSHA256"); } // source=paramdefault sink=kdf status=used [USED]
    static byte[] hashDefaultNeverCalled() throws Exception { return hash("MD2"); } // source=paramdefault sink=hash status=unused [UNUSED]

    static int paramDefaultCells() throws Exception {
        return hashDefault().length + hmacDefault().length + cipherDefault().length + signDefault().length + kdfDefault().length; // [USED]
    }

    static int envCells() throws Exception {
        String h = System.getenv().getOrDefault("MATRIX_HASH", "SHA-256"); // source=env sink=hash status=used [USED]
        String m = System.getenv().getOrDefault("MATRIX_HMAC", "HmacSHA256"); // source=env sink=hmac status=used [USED]
        String c = System.getenv().getOrDefault("MATRIX_CIPHER", "AES/GCM/NoPadding"); // source=env sink=cipher status=used [USED]
        String s = System.getenv().getOrDefault("MATRIX_SIG", "SHA256withRSA"); // source=env sink=signature status=used [USED]
        String k = System.getenv().getOrDefault("MATRIX_KDF", "PBKDF2WithHmacSHA512"); // source=env sink=kdf status=used [USED]
        String unused = System.getenv().getOrDefault("MATRIX_LEGACY_HASH", "MD5"); // source=env sink=hash status=unused [UNUSED]
        return hash(h).length + hmac(m).length + cipher(c).length + sign(s).length + kdf(k).length; // [USED]
    }

    static int concatCells() throws Exception {
        String h = "SHA" + "-" + "512"; // source=concat sink=hash status=used [USED]
        String m = "Hmac" + "SHA512"; // source=concat sink=hmac status=used [USED]
        String c = "AES" + "/" + "CTR" + "/" + "NoPadding"; // source=concat sink=cipher status=used [USED]
        String s = "SHA512" + "with" + "RSA"; // source=concat sink=signature status=used [USED]
        String k = "PBKDF2With" + "HmacSHA512"; // source=concat sink=kdf status=used [USED]
        String unused = "SHA" + "-1"; // source=concat sink=hash status=unused [UNUSED]
        return hash(h).length + hmac(m).length + cipher(c).length + sign(s).length + kdf(k).length; // [USED]
    }

    static int formatCells() throws Exception {
        String h = String.format("SHA-%d", 256); // source=format sink=hash status=used [USED]
        String m = String.format("HmacSHA%d", 256); // source=format sink=hmac status=used [USED]
        String c = String.format("AES/%s/%s", "GCM", "NoPadding"); // source=format sink=cipher status=used [USED]
        String s = "SHA%dwithRSA".formatted(256); // source=format sink=signature status=used [USED]
        String k = String.format("PBKDF2WithHmacSHA%d", 256); // source=format sink=kdf status=used [USED]
        String unused = String.format("SHA-%d", 1); // source=format sink=hash status=unused [UNUSED]
        return hash(h).length + hmac(m).length + cipher(c).length + sign(s).length + kdf(k).length; // [USED]
    }

    public static void main(String[] args) throws Exception {
        int total = literalCells() + localVarCells() + globalConstCells() + mapCells() + listIndexCells();
        total += functionReturnCells() + paramDefaultCells() + envCells() + concatCells() + formatCells();
        System.out.println("matrix bytes=" + total);
    }
}
