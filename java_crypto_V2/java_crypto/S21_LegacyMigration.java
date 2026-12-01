package com.acme.cryptoscan;

/*
 * Scenario s21 - legacy_migration
 * Deprecated-to-modern migration layer. Runtime feature flags keep BOTH paths live; compile-time
 * constant flags make the legacy path dead. Covers digest, cipher, stream cipher, RSA size, KDF and
 * TLS version migrations.
 */

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.ChaCha20ParameterSpec; // [USED]
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator; // [USED]
import org.bouncycastle.crypto.params.Argon2Parameters; // [USED]

public final class S21_LegacyMigration {

    // runtime flags: read from the environment, both branches reachable
    private static final boolean RUNTIME_LEGACY_HASH = Boolean.parseBoolean(System.getenv().getOrDefault("ACME_LEGACY_HASH", "false"));
    private static final boolean RUNTIME_LEGACY_CIPHER = Boolean.parseBoolean(System.getenv().getOrDefault("ACME_LEGACY_CIPHER", "false"));
    private static final boolean RUNTIME_PQ_SIGNATURES = Boolean.parseBoolean(System.getenv().getOrDefault("ACME_PQ", "false"));

    // compile-time constants: legacy branch is dead
    private static final boolean COMPILE_TIME_LEGACY_STREAM = false;
    private static final boolean COMPILE_TIME_LEGACY_TLS = false;
    private static final boolean COMPILE_TIME_LEGACY_KDF = false;

    private static final byte[] KEY32 = new byte[32];

    private S21_LegacyMigration() {}

    // ---- md5 / sha1 -> sha256 (runtime flag) ------------------------------------------------------
    static byte[] fingerprint(byte[] data) throws Exception {
        if (RUNTIME_LEGACY_HASH) {
            byte[] md5 = MessageDigest.getInstance("MD5").digest(data); // [USED]
            byte[] sha1 = MessageDigest.getInstance("SHA-1").digest(data); // [USED]
            return concat(md5, sha1);
        }
        return MessageDigest.getInstance("SHA-256").digest(data); // [USED]
    }

    // ---- DES / 3DES -> AES-GCM (runtime flag) ----------------------------------------------------------
    static byte[] encryptRecord(byte[] data) throws Exception {
        if (RUNTIME_LEGACY_CIPHER) {
            Cipher des = Cipher.getInstance("DES/CBC/PKCS5Padding"); // [USED]
            des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[8], "DES"), new IvParameterSpec(new byte[8])); // [USED]
            Cipher tdes = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // [USED]
            tdes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[24], "DESede"), new IvParameterSpec(new byte[8])); // [USED]
            return concat(des.doFinal(data), tdes.doFinal(data)); // [USED]
        }
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY32, "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
        return gcm.doFinal(data); // [USED]
    }

    // ---- RC4 -> ChaCha20 (compile-time constant: legacy is dead) ----------------------------------------
    static byte[] streamEncrypt(byte[] data) throws Exception {
        if (COMPILE_TIME_LEGACY_STREAM) {
            Cipher rc4 = Cipher.getInstance("ARCFOUR"); // [DEAD]
            rc4.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "ARCFOUR")); // [DEAD]
            return rc4.doFinal(data); // [DEAD]
        }
        Cipher chacha = Cipher.getInstance("ChaCha20"); // [USED]
        chacha.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY32, "ChaCha20"), new ChaCha20ParameterSpec(new byte[12], 1)); // [USED]
        return chacha.doFinal(data); // [USED]
    }

    // ---- RSA-1024 -> RSA-3072 -> ML-DSA (runtime flag selects the PQ path) ----------------------------------
    static byte[] signRelease(byte[] data) throws Exception {
        if (RUNTIME_PQ_SIGNATURES) {
            KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-DSA-65", "BC"); // [USED]
            Signature s = Signature.getInstance("ML-DSA", "BC"); // [USED]
            s.initSign(pq.generateKeyPair().getPrivate()); // [USED]
            s.update(data); // [USED]
            return s.sign(); // [USED]
        }
        int bits = 3072; // [USED]
        int retiredBits = 1024; // [UNUSED]
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // [USED]
        rsa.initialize(bits); // [USED]
        KeyPair kp = rsa.generateKeyPair(); // [USED]
        Signature s = Signature.getInstance("SHA256withRSA"); // [USED]
        s.initSign(kp.getPrivate()); // [USED]
        s.update(data); // [USED]
        return s.sign(); // [USED]
    }

    // ---- PBKDF2 -> Argon2id (compile-time constant: legacy KDF is dead) --------------------------------------
    static byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        if (COMPILE_TIME_LEGACY_KDF) {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // [DEAD]
            return f.generateSecret(new PBEKeySpec(password, salt, 10_000, 256)).getEncoded(); // [DEAD]
        }
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withSalt(salt).withIterations(3).withMemoryAsKB(65536).withParallelism(4).build(); // [USED]
        Argon2BytesGenerator gen = new Argon2BytesGenerator(); // [USED]
        gen.init(params); // [USED]
        byte[] out = new byte[32];
        gen.generateBytes(password, out); // [USED]
        return out;
    }

    // ---- TLS 1.0 -> TLS 1.3 (compile-time constant: legacy is dead) ------------------------------------------
    static SSLContext tlsContext() throws Exception {
        if (COMPILE_TIME_LEGACY_TLS) {
            SSLContext legacy = SSLContext.getInstance("TLSv1"); // [DEAD]
            legacy.init(null, null, null); // [DEAD]
            return legacy;
        }
        SSLContext ctx = SSLContext.getInstance("TLSv1.3"); // [USED]
        ctx.init(null, null, null); // [USED]
        return ctx;
    }

    // ---- stored-hash rehash on read: both schemes live until every row is migrated -----------------------------------
    static String rehashIfNeeded(String storedScheme, String stored, byte[] password) throws Exception {
        if (storedScheme.equals("md5") || storedScheme.equals("sha1")) { // [USED]
            String alg = storedScheme.equals("md5") ? "MD5" : "SHA-1"; // [USED]
            byte[] check = MessageDigest.getInstance(alg).digest(password); // [USED]
            if (MessageDigest.isEqual(check, java.util.HexFormat.of().parseHex(stored))) { // [USED]
                return "sha256:" + java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(password)); // [USED]
            }
        }
        return storedScheme + ":" + stored;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    public static void main(String[] args) throws Exception {
        byte[] data = "release-4.2.0.tar.gz".getBytes(StandardCharsets.UTF_8);
        System.out.println(fingerprint(data).length + encryptRecord(data).length + streamEncrypt(data).length);
        System.out.println(signRelease(data).length + deriveKey("pw".toCharArray(), new byte[16]).length + tlsContext().getProtocol());
        System.out.println(rehashIfNeeded("md5", "d41d8cd98f00b204e9800998ecf8427e", new byte[0])); // [USED]
    }
}
