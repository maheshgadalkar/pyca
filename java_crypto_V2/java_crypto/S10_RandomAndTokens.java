package com.acme.cryptoscan;

/*
 * Scenario s10 - random_and_tokens
 * Session-token, nonce, IV, salt and one-time-password service. Secure RNG sources and DRBG names
 * sit next to insecure generators that only look like crypto (tagged as false positives).
 */

import java.nio.ByteBuffer;
import java.security.DrbgParameters;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.random.RandomGenerator;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.prng.SP800SecureRandomBuilder; // [USED]
import org.bouncycastle.crypto.prng.X931SecureRandomBuilder; // [USED]
import org.bouncycastle.crypto.digests.SHA512Digest; // [USED]
import org.bouncycastle.crypto.engines.AESEngine; // [USED]
import org.bouncycastle.crypto.macs.HMac; // [USED]
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class S10_RandomAndTokens {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final SecureRandom SECURE = new SecureRandom(); // [USED]
    private static final Random LEGACY_RNG = new Random(42); // [FP]
    private static final List<String> DRBG_NAMES = List.of("Hash_DRBG", "HMAC_DRBG", "CTR_DRBG"); // [USED]
    private static final String DISABLED_DRBG = "ChaCha20-DRBG"; // [UNUSED]
    // Dual_EC_DRBG was removed from SP 800-90A after the backdoor disclosure; never configure it. [COMMENT]
    // Fortuna and Yarrow are the BSD / macOS kernel designs, not exposed through JCA. [COMMENT]

    private S10_RandomAndTokens() {}

    // ---- secure sources -------------------------------------------------------
    static byte[] sessionToken() { // [USED]
        byte[] token = new byte[32];
        SECURE.nextBytes(token); // [USED]
        return token;
    }

    static SecureRandom namedSource(String name) throws Exception { // [USED]
        return switch (name) {
            case "sha1prng" -> SecureRandom.getInstance("SHA1PRNG"); // [USED]
            case "native" -> SecureRandom.getInstance("NativePRNG"); // [USED]
            case "blocking" -> SecureRandom.getInstance("NativePRNGBlocking"); // [USED]
            case "nonblocking" -> SecureRandom.getInstance("NativePRNGNonBlocking"); // [USED]
            case "windows" -> SecureRandom.getInstance("Windows-PRNG"); // [USED]
            case "strong" -> SecureRandom.getInstanceStrong(); // [USED]
            default -> SecureRandom.getInstance("DRBG"); // [USED]
        };
    }

    static SecureRandom drbgWithParams(String family) throws Exception { // [USED]
        String algorithm = DRBG_NAMES.contains(family) ? family : "Hash_DRBG"; // [USED]
        Security.setProperty("securerandom.drbg.config", algorithm + ",SHA-256,128,pr_and_reseed"); // [USED]
        return SecureRandom.getInstance("DRBG", DrbgParameters.instantiation(256, DrbgParameters.Capability.PR_AND_RESEED, "acme".getBytes())); // [USED]
    }

    static SecureRandom bouncyCastleDrbg(boolean hmacVariant) { // [USED]
        SP800SecureRandomBuilder builder = new SP800SecureRandomBuilder(SECURE, true); // [USED]
        if (hmacVariant) { // [USED]
            return builder.buildHMAC(new HMac(new SHA512Digest()), new byte[32], false); // [USED]
        }
        return builder.buildCTR(new AESEngine(), 256, new byte[32], false); // [USED]
    }

    static SecureRandom ansiX931() { // [USED]
        return new X931SecureRandomBuilder(SECURE, false).build(new AESEngine(), new org.bouncycastle.crypto.params.KeyParameter(new byte[32]), false); // [USED]
    }

    static byte[] iv(int lenBytes) { // [USED]
        byte[] iv = new byte[lenBytes];
        SECURE.nextBytes(iv); // [USED]
        return iv;
    }

    static byte[] nonce96() { return iv(12); } // [USED]
    static byte[] salt() { return iv(16); } // [USED]

    static String uuidV4() { // [FP]
        return UUID.randomUUID().toString(); // [FP]
    }

    static String urlSafeToken() { // [USED]
        byte[] raw = sessionToken(); // [USED]
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw); // [FP]
    }

    static javax.crypto.SecretKey freshAesKey() throws Exception { // [USED]
        KeyGenerator kg = KeyGenerator.getInstance("AES"); // [USED]
        kg.init(256, SECURE); // [USED]
        return kg.generateKey(); // [USED]
    }

    // ---- insecure generators: bait, not crypto -------------------------------
    static int shardSelector(int shards) { // [FP]
        return LEGACY_RNG.nextInt(shards); // [FP]
    }

    static double jitterMillis() { // [FP]
        return Math.random() * 250.0; // [FP]
    }

    static long requestId() { // [FP]
        return ThreadLocalRandom.current().nextLong(); // [FP]
    }

    static long xorshift64(long seed) { // [FP]
        long x = seed;
        x ^= x << 13;
        x ^= x >>> 7;
        x ^= x << 17;
        return x; // xorshift is a statistical PRNG, not a CSPRNG [FP]
    }

    static int lcg(int state) { // [FP]
        return state * 1103515245 + 12345; // LCG step [FP]
    }

    static RandomGenerator mersenneLike() { // [FP]
        return RandomGenerator.of("L64X128MixRandom"); // [FP]
    }

    static long pcg32(long state) { // [FP]
        long x = state * 6364136223846793005L + 1442695040888963407L; // PCG [FP]
        return (x >>> 27) ^ (x >>> 45);
    }

    // ---- TOTP / HOTP ------------------------------------------------------------ // [COMMENT]
    static final String TOTP_DEFAULT = "HmacSHA1"; // [USED]
    static final String TOTP_STRONG = "HmacSHA256"; // [USED]
    static final String TOTP_STRONGEST = "HmacSHA512"; // [USED]

    static int hotp(byte[] secret, long counter, String hmacAlg, int digits) throws Exception { // [USED]
        Mac mac = Mac.getInstance(hmacAlg); // [USED]
        mac.init(new SecretKeySpec(secret, hmacAlg)); // [USED]
        byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array()); // [USED]
        int offset = h[h.length - 1] & 0x0f;
        int bin = ((h[offset] & 0x7f) << 24) | ((h[offset + 1] & 0xff) << 16) | ((h[offset + 2] & 0xff) << 8) | (h[offset + 3] & 0xff);
        return bin % (int) Math.pow(10, digits);
    }

    static int totp(byte[] secret, long unixSeconds, String hmacAlg) throws Exception { // [USED]
        return hotp(secret, unixSeconds / 30, hmacAlg, 6); // [USED]
    }

    static int totpSha1(byte[] s) throws Exception { return totp(s, System.currentTimeMillis() / 1000, TOTP_DEFAULT); } // [USED]
    static int totpSha256(byte[] s) throws Exception { return totp(s, System.currentTimeMillis() / 1000, TOTP_STRONG); } // [USED]
    static int totpSha512(byte[] s) throws Exception { return totp(s, System.currentTimeMillis() / 1000, TOTP_STRONGEST); } // [USED]

    public static void main(String[] args) throws Exception {
        System.out.println(sessionToken().length + namedSource("strong").getAlgorithm() + drbgWithParams("HMAC_DRBG").getAlgorithm()); // [USED]
        System.out.println(bouncyCastleDrbg(true).getAlgorithm() + ansiX931().getAlgorithm() + nonce96().length + salt().length); // [USED]
        System.out.println(uuidV4() + urlSafeToken() + freshAesKey().getAlgorithm()); // [USED]
        System.out.println(shardSelector(8) + jitterMillis() + requestId() + xorshift64(1) + lcg(1) + pcg32(1) + mersenneLike().nextInt()); // [FP]
        byte[] secret = salt(); // [USED]
        System.out.println(totpSha1(secret) + totpSha256(secret) + totpSha512(secret)); // [USED]
    }
}
