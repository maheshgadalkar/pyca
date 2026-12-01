package com.acme.cryptoscan;

/*
 * Scenario s06 - kdf_password_hashing
 * Identity-service credential store and key-derivation toolbox: password hashing schemes with
 * tunable cost parameters held in variables, every PBKDF2 PRF, HKDF extract/expand/expand-label, [COMMENT]
 * NIST one-step / counter / feedback KDFs, TLS PRFs, MGF1, crypt(3) scheme detection, Windows [COMMENT]
 * legacy password hashes, balloon hashing and Wi-Fi passphrase derivation.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Security;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.codec.digest.Crypt; // [USED]
import org.apache.commons.codec.digest.Md5Crypt; // [USED]
import org.apache.commons.codec.digest.Sha2Crypt; // [USED]
import org.apache.commons.codec.digest.UnixCrypt; // [USED]
import org.bouncycastle.crypto.PBEParametersGenerator;
import org.bouncycastle.crypto.digests.SHA1Digest; // [USED]
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]
import org.bouncycastle.crypto.digests.SHA512Digest; // [USED]
import org.bouncycastle.crypto.generators.Argon2BytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.ConcatenationKDFGenerator; // [USED]
import org.bouncycastle.crypto.generators.HKDFBytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.KDF2BytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.KDFCounterBytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.KDFFeedbackBytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.MGF1BytesGenerator; // [USED]
import org.bouncycastle.crypto.generators.OpenBSDBCrypt; // [USED]
import org.bouncycastle.crypto.generators.PKCS5S1ParametersGenerator; // [USED]
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator; // [USED]
import org.bouncycastle.crypto.generators.SCrypt; // [USED]
import org.bouncycastle.crypto.macs.HMac; // [USED]
import org.bouncycastle.crypto.params.Argon2Parameters; // [USED]
import org.bouncycastle.crypto.params.HKDFParameters; // [USED]
import org.bouncycastle.crypto.params.KDFCounterParameters; // [USED]
import org.bouncycastle.crypto.params.KDFFeedbackParameters; // [USED]
import org.bouncycastle.crypto.params.KDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.MGFParameters; // [USED]
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.PRFAlgorithm; // [USED]
import org.bouncycastle.tls.crypto.CryptoHashAlgorithm;
import org.bouncycastle.tls.crypto.TlsCryptoUtils;
import org.bouncycastle.tls.crypto.TlsSecret;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder; // [USED]
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; // [USED]
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder; // [USED]

import com.password4j.Password;

import de.mkammerer.argon2.Argon2; // [USED]
import de.mkammerer.argon2.Argon2Factory; // [USED]

public final class S06_KdfPasswordHashing {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final SecureRandom RNG = new SecureRandom(); // [USED]
    private static final byte[] SALT = new byte[16];

    // tunable cost parameters
    static final int BCRYPT_COST = 12; // [USED]
    static final int SCRYPT_N = 1 << 15; // [USED]
    static final int SCRYPT_R = 8; // [USED]
    static final int SCRYPT_P = 1; // [USED]
    static final int ARGON_T = 3; // [USED]
    static final int ARGON_M_KB = 65536; // [USED]
    static final int ARGON_P = 4; // [USED]
    static final int PBKDF2_ITERATIONS = 600_000; // [USED]
    static final int WPA_ITERATIONS = 4096; // [USED]

    /** Schemes we recognise in /etc/shadow but cannot verify on the JVM. */
    static final List<String> UNSUPPORTED_SCHEMES = List.of("yescrypt", "bsdicrypt", "Catena", "Lyra2", "Makwa", "gost-yescrypt"); // [UNUSED]

    private S06_KdfPasswordHashing() {}

    // ---- PBKDF1 / PBKDF2 --------------------------------------------------- // [COMMENT]
    static byte[] pbkdf1(char[] pw) { // [USED]
        PKCS5S1ParametersGenerator gen = new PKCS5S1ParametersGenerator(new SHA1Digest()); // [USED]
        gen.init(PBEParametersGenerator.PKCS5PasswordToBytes(pw), SALT, 1000); // [USED]
        return ((KeyParameter) gen.generateDerivedParameters(128)).getKey(); // [USED]
    }

    static final String[] PBKDF2_PRFS = { // [USED]
            "PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA224", "PBKDF2WithHmacSHA256", // [USED]
            "PBKDF2WithHmacSHA384", "PBKDF2WithHmacSHA512", "PBKDF2WithHmacSHA512/256" // [USED]
    };
    static final String[] PBKDF2_BC_PRFS = {"PBKDF2WithHmacSHA3-256", "PBKDF2WithHmacSHA3-512", "PBKDF2WithHmacSM3"}; // [USED]

    static byte[] pbkdf2EveryPrf(char[] pw) throws Exception { // [USED]
        byte[] acc = new byte[32];
        for (String prf : PBKDF2_PRFS) { // [USED]
            SecretKeyFactory f = SecretKeyFactory.getInstance(prf); // [USED]
            byte[] k = f.generateSecret(new PBEKeySpec(pw, SALT, PBKDF2_ITERATIONS, 256)).getEncoded(); // [USED]
            acc = xor(acc, k);
        }
        for (String prf : PBKDF2_BC_PRFS) { // [USED]
            SecretKeyFactory f = SecretKeyFactory.getInstance(prf, "BC"); // [USED]
            byte[] k = f.generateSecret(new PBEKeySpec(pw, SALT, 10_000, 256)).getEncoded(); // [USED]
            acc = xor(acc, k);
        }
        return acc;
    }

    static byte[] pbkdf2Lightweight(char[] pw) { // [USED]
        PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(new SHA256Digest()); // [USED]
        gen.init(PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(pw), SALT, PBKDF2_ITERATIONS); // [USED]
        return ((KeyParameter) gen.generateDerivedMacParameters(256)).getKey(); // [USED]
    }

    static byte[] wpaPsk(String ssid, char[] passphrase) throws Exception { // [USED]
        byte[] ssidSalt = ssid.getBytes(StandardCharsets.UTF_8);
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // [USED]
        return f.generateSecret(new PBEKeySpec(passphrase, ssidSalt, WPA_ITERATIONS, 256)).getEncoded(); // [USED]
    }

    // ---- bcrypt / scrypt / argon2 ----------------------------------------- // [COMMENT]
    static String bcryptHash(char[] pw) { // [USED]
        String viaBc = OpenBSDBCrypt.generate("2b", pw, SALT, BCRYPT_COST); // [USED]
        String viaSpring = new BCryptPasswordEncoder(BCRYPT_COST).encode(new String(pw)); // [USED]
        return viaBc + "|" + viaSpring;
    }

    static byte[] scryptHash(char[] pw) { // [USED]
        byte[] raw = SCrypt.generate(new String(pw).getBytes(StandardCharsets.UTF_8), SALT, SCRYPT_N, SCRYPT_R, SCRYPT_P, 32); // [USED]
        String spring = new SCryptPasswordEncoder(SCRYPT_N, SCRYPT_R, SCRYPT_P, 32, 16).encode(new String(pw)); // [USED]
        return xor(raw, spring.getBytes(StandardCharsets.UTF_8));
    }

    static byte[] argon2(char[] pw, int type) { // [USED]
        Argon2Parameters params = new Argon2Parameters.Builder(type) // [USED]
                .withVersion(Argon2Parameters.ARGON2_VERSION_13) // [USED]
                .withIterations(ARGON_T) // [USED]
                .withMemoryAsKB(ARGON_M_KB) // [USED]
                .withParallelism(ARGON_P) // [USED]
                .withSalt(SALT)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator(); // [USED]
        gen.init(params); // [USED]
        byte[] out = new byte[32];
        gen.generateBytes(pw, out); // [USED]
        return out;
    }

    static byte[] argon2id(char[] pw) { return argon2(pw, Argon2Parameters.ARGON2_id); } // [USED]
    static byte[] argon2i(char[] pw) { return argon2(pw, Argon2Parameters.ARGON2_i); } // [USED]
    static byte[] argon2d(char[] pw) { return argon2(pw, Argon2Parameters.ARGON2_d); } // [USED]

    static String argon2ThirdParty(char[] pw) { // [USED]
        Argon2 jvm = Argon2Factory.create(Argon2Factory.Argon2Types.ARGON2id); // [USED]
        String a = jvm.hash(ARGON_T, ARGON_M_KB, ARGON_P, pw); // [USED]
        String b = new Argon2PasswordEncoder(16, 32, ARGON_P, ARGON_M_KB, ARGON_T).encode(new String(pw)); // [USED]
        return a + b;
    }

    static String balloon(char[] pw) { // [USED]
        return Password.hash(new String(pw)).addRandomSalt().withBalloonHashing().getResult(); // [USED]
    }

    // ---- HKDF: extract / expand / expand-label ------------------------------ // [COMMENT]
    static byte[] hkdfExtractAndExpand(byte[] ikm, byte[] info) { // [USED]
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest()); // [USED]
        hkdf.init(new HKDFParameters(ikm, SALT, info)); // [USED]
        byte[] okm = new byte[42];
        hkdf.generateBytes(okm, 0, okm.length); // [USED]
        return okm;
    }

    static byte[] hkdfExtractOnly(byte[] ikm) { // [USED]
        HMac extract = new HMac(new SHA512Digest()); // [USED]
        extract.init(new KeyParameter(SALT)); // [USED]
        extract.update(ikm, 0, ikm.length); // [USED]
        byte[] prk = new byte[extract.getMacSize()];
        extract.doFinal(prk, 0); // [USED]
        return prk;
    }

    static byte[] hkdfExpandOnly(byte[] prk, byte[] info) { // [USED]
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA512Digest()); // [USED]
        hkdf.init(HKDFParameters.skipExtractParameters(prk, info)); // [USED]
        byte[] okm = new byte[64];
        hkdf.generateBytes(okm, 0, 64); // [USED]
        return okm;
    }

    static TlsSecret hkdfExpandLabel(TlsSecret secret) { // [USED]
        return TlsCryptoUtils.hkdfExpandLabel(secret, CryptoHashAlgorithm.sha256, "tls13 key", new byte[0], 16); // [USED]
    }

    static byte[] hkdfTink(byte[] ikm, byte[] info) throws Exception { // [USED]
        return com.google.crypto.tink.subtle.Hkdf.computeHkdf("HMACSHA256", ikm, SALT, info, 32); // [USED]
    }

    // ---- NIST SP 800-56 / 800-108 KDFs ------------------------------------
    static byte[] x963Kdf(byte[] shared, byte[] sharedInfo) { // [USED]
        KDF2BytesGenerator x963 = new KDF2BytesGenerator(new SHA256Digest()); // [USED]
        x963.init(new KDFParameters(shared, sharedInfo)); // [USED]
        byte[] out = new byte[32];
        x963.generateBytes(out, 0, 32); // [USED]
        return out;
    }

    static byte[] concatKdf(byte[] shared, byte[] otherInfo) { // [USED]
        ConcatenationKDFGenerator sskdf = new ConcatenationKDFGenerator(new SHA256Digest()); // [USED]
        sskdf.init(new KDFParameters(shared, otherInfo)); // [USED]
        byte[] out = new byte[32];
        sskdf.generateBytes(out, 0, 32); // [USED]
        return out;
    }

    static byte[] kbkdfCounter(byte[] ki, byte[] label) { // [USED]
        KDFCounterBytesGenerator kbkdf = new KDFCounterBytesGenerator(new HMac(new SHA256Digest())); // [USED]
        kbkdf.init(new KDFCounterParameters(ki, label, 32)); // [USED]
        byte[] out = new byte[32];
        kbkdf.generateBytes(out, 0, 32); // [USED]
        return out;
    }

    static byte[] kbkdfFeedback(byte[] ki, byte[] label) { // [USED]
        KDFFeedbackBytesGenerator kbkdf = new KDFFeedbackBytesGenerator(new HMac(new SHA512Digest())); // [USED]
        kbkdf.init(KDFFeedbackParameters.createWithCounter(ki, SALT, label, 32)); // [USED]
        byte[] out = new byte[64];
        kbkdf.generateBytes(out, 0, 64); // [USED]
        return out;
    }

    static int tlsPrfFor(boolean modernSuite) { // [USED]
        return modernSuite ? PRFAlgorithm.tls_prf_sha256 : PRFAlgorithm.tls_prf_legacy; // [USED]
    }

    static int tlsPrfSha384() { return PRFAlgorithm.tls_prf_sha384; } // [USED]

    static byte[] mgf1(byte[] seed) { // [USED]
        MGF1BytesGenerator mgf = new MGF1BytesGenerator(new SHA1Digest()); // [USED]
        mgf.init(new MGFParameters(seed)); // [USED]
        byte[] mask = new byte[48];
        mgf.generateBytes(mask, 0, mask.length); // [USED]
        return mask;
    }

    // ---- crypt(3) family ----------------------------------------------------- // [COMMENT]
    static String cryptFor(String scheme, String pw) { // [USED]
        return switch (scheme) {
            case "md5crypt" -> Crypt.crypt(pw, "$1$Qx9fL3kz"); // [USED]
            case "sha256crypt" -> Crypt.crypt(pw, "$5$rounds=5000$saltsalt"); // [USED]
            case "sha512crypt" -> Crypt.crypt(pw, "$6$rounds=656000$saltsalt"); // [USED]
            case "apr1" -> Md5Crypt.apr1Crypt(pw.getBytes(StandardCharsets.UTF_8)); // [USED]
            case "descrypt" -> UnixCrypt.crypt(pw.getBytes(StandardCharsets.UTF_8), "ab"); // [USED]
            default -> Sha2Crypt.sha512Crypt(pw.getBytes(StandardCharsets.UTF_8)); // [USED]
        };
    }

    static String detectScheme(String shadowEntry) { // [USED]
        if (shadowEntry.startsWith("$1$")) return "md5crypt"; // [USED]
        if (shadowEntry.startsWith("$5$")) return "sha256crypt"; // [USED]
        if (shadowEntry.startsWith("$6$")) return "sha512crypt"; // [USED]
        if (shadowEntry.startsWith("$2a$") || shadowEntry.startsWith("$2b$") || shadowEntry.startsWith("$2y$")) return "bcrypt"; // [USED]
        if (shadowEntry.startsWith("$argon2id$")) return "argon2id"; // [USED]
        if (shadowEntry.startsWith("$7$")) return "scrypt"; // [USED]
        if (shadowEntry.startsWith("$y$")) return "yescrypt"; // [UNUSED]
        return "descrypt"; // [USED]
    }

    static boolean verifyShadow(String entry, char[] pw) { // [USED]
        String scheme = detectScheme(entry); // [USED]
        return switch (scheme) {
            case "bcrypt" -> OpenBSDBCrypt.checkPassword(entry, pw); // [USED]
            case "argon2id" -> MessageDigest.isEqual(argon2id(pw), entry.getBytes(StandardCharsets.UTF_8)); // [USED]
            case "scrypt" -> MessageDigest.isEqual(scryptHash(pw), entry.getBytes(StandardCharsets.UTF_8)); // [USED]
            case "yescrypt" -> throw new UnsupportedOperationException("yescrypt is not available on the JVM"); // [COMMENT]
            default -> cryptFor(scheme, new String(pw)).equals(entry); // [USED]
        };
    }

    // ---- Windows legacy hashes -------------------------------------------
    static byte[] ntlmHash(String pw) throws Exception { // [USED]
        byte[] utf16le = pw.getBytes(StandardCharsets.UTF_16LE);
        return MessageDigest.getInstance("MD4", "BC").digest(utf16le); // [USED]
    }

    static byte[] lmHash(String pw) throws Exception { // [USED]
        byte[] magic = "KGS!@#$%".getBytes(StandardCharsets.US_ASCII);
        byte[] upper = String.format("%-14s", pw.toUpperCase()).substring(0, 14).getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[16];
        for (int half = 0; half < 2; half++) {
            byte[] k7 = java.util.Arrays.copyOfRange(upper, half * 7, half * 7 + 7);
            Cipher des = Cipher.getInstance("DES/ECB/NoPadding"); // [USED]
            des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(expandParity(k7), "DES")); // [USED]
            System.arraycopy(des.doFinal(magic), 0, out, half * 8, 8); // [USED]
        }
        return out;
    }

    private static byte[] expandParity(byte[] k7) {
        byte[] k8 = new byte[8];
        k8[0] = (byte) (k7[0] & 0xFE);
        k8[1] = (byte) (((k7[0] << 7) | ((k7[1] & 0xFF) >> 1)) & 0xFE);
        k8[2] = (byte) (((k7[1] << 6) | ((k7[2] & 0xFF) >> 2)) & 0xFE);
        k8[3] = (byte) (((k7[2] << 5) | ((k7[3] & 0xFF) >> 3)) & 0xFE);
        k8[4] = (byte) (((k7[3] << 4) | ((k7[4] & 0xFF) >> 4)) & 0xFE);
        k8[5] = (byte) (((k7[4] << 3) | ((k7[5] & 0xFF) >> 5)) & 0xFE);
        k8[6] = (byte) (((k7[5] << 2) | ((k7[6] & 0xFF) >> 6)) & 0xFE);
        k8[7] = (byte) ((k7[6] << 1) & 0xFE);
        return k8;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[Math.min(a.length, b.length)];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        RNG.nextBytes(SALT); // [USED]
        char[] pw = "correct horse battery staple".toCharArray();
        byte[] ikm = new byte[32];
        Map<String, Object> report = Map.of(
                "pbkdf1", pbkdf1(pw).length, // [USED]
                "pbkdf2", pbkdf2EveryPrf(pw).length + pbkdf2Lightweight(pw).length, // [USED]
                "wpa", wpaPsk("acme-guest", pw).length, // [USED]
                "bcrypt", bcryptHash(pw), // [USED]
                "scrypt", scryptHash(pw).length, // [USED]
                "argon2", argon2id(pw).length + argon2i(pw).length + argon2d(pw).length + argon2ThirdParty(pw), // [USED]
                "balloon", balloon(pw), // [USED]
                "hkdf", hkdfExtractAndExpand(ikm, SALT).length + hkdfExpandOnly(hkdfExtractOnly(ikm), SALT).length + hkdfTink(ikm, SALT).length, // [USED]
                "kdf", x963Kdf(ikm, SALT).length + concatKdf(ikm, SALT).length + kbkdfCounter(ikm, SALT).length + kbkdfFeedback(ikm, SALT).length, // [USED]
                "misc", tlsPrfFor(true) + tlsPrfSha384() + mgf1(SALT).length + ntlmHash("pw").length + lmHash("pw").length // [USED]
        );
        System.out.println(report);
        System.out.println(verifyShadow("$6$rounds=656000$saltsalt$x", pw)); // [USED]
    }
}
