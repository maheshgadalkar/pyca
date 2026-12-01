package com.acme.cryptoscan;

/*
 * Scenario s01 - hash_all_algorithms
 * Firmware-image checksum service: every digest JCA + BouncyCastle can name, each really invoked.
 * Three styles in one file: direct BC lightweight constructors, MessageDigest.getInstance("name"), [COMMENT]
 * and names carried by a variable. A few declared names never reach a digest API.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class S01_HashAllAlgorithms {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final byte[] IMAGE = "firmware-image-v2.14.0".getBytes(StandardCharsets.UTF_8);

    /** Declared for a future "legacy verification" feature, never consumed. */
    private static final String LEGACY_DIGEST = "MD4"; // [UNUSED]
    private static final String PLANNED_DIGEST = "SHA-0"; // [UNUSED]
    static final String[] NOT_AVAILABLE_IN_JVM = {"HAVAL", "MDC-2", "Groestl", "JH", "LSH-256", "Panama", "Snefru", "RadioGatun", "TurboSHAKE"}; // [UNUSED]

    private S01_HashAllAlgorithms() {}

    // ------------------------------------------------------------------
    // Style 1: direct BouncyCastle lightweight constructors
    // ------------------------------------------------------------------
    static Map<String, byte[]> directConstructors() {
        Map<String, byte[]> out = new LinkedHashMap<>(); // [FP]
        out.put("md2", run(new MD2Digest())); // [USED]
        out.put("md4", run(new MD4Digest())); // [USED]
        out.put("md5", run(new MD5Digest())); // [USED]
        out.put("sha1", run(new SHA1Digest())); // [USED]
        out.put("sha224", run(new SHA224Digest())); // [USED]
        out.put("sha256", run(new SHA256Digest())); // [USED]
        out.put("sha384", run(new SHA384Digest())); // [USED]
        out.put("sha512", run(new SHA512Digest())); // [USED]
        out.put("sha512/224", run(new SHA512tDigest(224))); // [USED]
        out.put("sha512/256", run(new SHA512tDigest(256))); // [USED]
        out.put("sha3-224", run(new SHA3Digest(224))); // [USED]
        out.put("sha3-256", run(new SHA3Digest(256))); // [USED]
        out.put("sha3-384", run(new SHA3Digest(384))); // [USED]
        out.put("sha3-512", run(new SHA3Digest(512))); // [USED]
        out.put("keccak-224", run(new KeccakDigest(224))); // [USED]
        out.put("keccak-256", run(new KeccakDigest(256))); // [USED]
        out.put("keccak-384", run(new KeccakDigest(384))); // [USED]
        out.put("keccak-512", run(new KeccakDigest(512))); // [USED]
        out.put("blake2b-512", run(new Blake2bDigest(512))); // [USED]
        out.put("blake2b-256", run(new Blake2bDigest(256))); // [USED]
        out.put("blake2s-256", run(new Blake2sDigest(256))); // [USED]
        out.put("blake3-256", run(new Blake3Digest(256))); // [USED]
        out.put("ripemd128", run(new RIPEMD128Digest())); // [USED]
        out.put("ripemd160", run(new RIPEMD160Digest())); // [USED]
        out.put("ripemd256", run(new RIPEMD256Digest())); // [USED]
        out.put("ripemd320", run(new RIPEMD320Digest())); // [USED]
        out.put("whirlpool", run(new WhirlpoolDigest())); // [USED]
        out.put("tiger", run(new TigerDigest())); // [USED]
        out.put("gost3411-94", run(new GOST3411Digest())); // [USED]
        out.put("streebog-256", run(new GOST3411_2012_256Digest())); // [USED]
        out.put("streebog-512", run(new GOST3411_2012_512Digest())); // [USED]
        out.put("sm3", run(new SM3Digest())); // [USED]
        out.put("skein-256-256", run(new SkeinDigest(SkeinDigest.SKEIN_256, 256))); // [USED]
        out.put("skein-512-512", run(new SkeinDigest(SkeinDigest.SKEIN_512, 512))); // [USED]
        out.put("skein-1024-1024", run(new SkeinDigest(SkeinDigest.SKEIN_1024, 1024))); // [USED]
        out.put("kupyna-256", run(new DSTU7564Digest(256))); // [USED]
        out.put("haraka-256", run(new Haraka256Digest())); // [USED]
        out.put("ascon-hash", run(new AsconDigest(AsconDigest.AsconParameters.AsconHash))); // [USED]
        out.put("photon-beetle", run(new PhotonBeetleDigest())); // [USED]
        out.put("esch-256", run(new SparkleDigest(SparkleDigest.SparkleParameters.ESCH256))); // [USED]
        out.put("xoodyak", run(new XoodyakDigest())); // [USED]
        out.put("isap", run(new ISAPDigest())); // [USED]
        return out;
    }

    static Map<String, byte[]> extendableOutput() {
        Map<String, byte[]> out = new LinkedHashMap<>(); // [FP]
        byte[] customization = "acme-firmware".getBytes(StandardCharsets.UTF_8);
        out.put("shake128", squeeze(new SHAKEDigest(128), 32)); // [USED]
        out.put("shake256", squeeze(new SHAKEDigest(256), 64)); // [USED]
        out.put("cshake128", squeeze(new CSHAKEDigest(128, null, customization), 32)); // [USED]
        out.put("cshake256", squeeze(new CSHAKEDigest(256, null, customization), 64)); // [USED]
        out.put("parallelhash128", squeeze(new ParallelHash(128, customization, 8), 32)); // [USED]
        out.put("tuplehash256", squeeze(new TupleHash(256, customization), 64)); // [USED]
        out.put("kangarootwelve", squeeze(new Kangaroo.KangarooTwelve(256), 32)); // [USED]
        return out;
    }

    private static byte[] run(Digest d) {
        d.update(IMAGE, 0, IMAGE.length); // [USED]
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    private static byte[] squeeze(Xof xof, int outLen) {
        xof.update(IMAGE, 0, IMAGE.length); // [USED]
        byte[] out = new byte[outLen];
        xof.doFinal(out, 0, outLen); // [USED]
        return out;
    }

    // ------------------------------------------------------------------
    // Style 2: by-name string API (JCA MessageDigest.getInstance) // [COMMENT]
    // ------------------------------------------------------------------
    static final String[] JDK_NAMES = {
            "MD2", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", // [USED]
            "SHA-512/224", "SHA-512/256", // [USED]
            "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512" // [USED]
    };

    static final String[] BC_NAMES = {
            "MD4", "RIPEMD128", "RIPEMD160", "RIPEMD256", "RIPEMD320", // [USED]
            "WHIRLPOOL", "TIGER", "GOST3411", "GOST3411-2012-256", "GOST3411-2012-512", // [USED]
            "SM3", "BLAKE2B-512", "BLAKE2S-256", "BLAKE3-256", // [USED]
            "KECCAK-256", "KECCAK-512", "SHAKE128-256", "SHAKE256-512", // [USED]
            "SKEIN-512-256", "DSTU7564-512", "HARAKA-512", "PARALLELHASH128-256", "TUPLEHASH256-512" // [USED]
    };

    static Map<String, String> byName() throws NoSuchAlgorithmException {
        Map<String, String> hex = new LinkedHashMap<>(); // [FP]
        for (String name : JDK_NAMES) {
            MessageDigest md = MessageDigest.getInstance(name); // [USED]
            hex.put(name, toHex(md.digest(IMAGE))); // [USED]
        }
        for (String name : BC_NAMES) {
            try {
                MessageDigest md = MessageDigest.getInstance(name, "BC"); // [USED]
                hex.put(name, toHex(md.digest(IMAGE))); // [USED]
            } catch (java.security.NoSuchProviderException e) {
                throw new IllegalStateException("BouncyCastle provider missing", e);
            }
        }
        return hex;
    }

    /** Enumerate whatever the runtime offers and hash with each of them. */
    static List<String> everythingTheRuntimeKnows() throws NoSuchAlgorithmException {
        List<String> report = new ArrayList<>();
        Set<String> names = Security.getAlgorithms("MessageDigest");
        for (String n : names) {
            MessageDigest md = MessageDigest.getInstance(n); // [USED]
            md.update(IMAGE); // [USED]
            report.add(n + "=" + toHex(md.digest())); // [USED]
        }
        return report;
    }

    // ------------------------------------------------------------------
    // Style 3: algorithm name carried by a variable
    // ------------------------------------------------------------------
    static String imageChecksum() throws NoSuchAlgorithmException {
        String digestName = "SHA-512/256"; // [USED]
        MessageDigest md = MessageDigest.getInstance(digestName); // [USED]
        return toHex(md.digest(IMAGE)); // [USED]
    }

    static String manifestChecksum() throws NoSuchAlgorithmException {
        String hashAlg = "SHA3-384"; // [USED]
        String provider = "BC";
        MessageDigest md;
        try {
            md = MessageDigest.getInstance(hashAlg, provider); // [USED]
        } catch (java.security.NoSuchProviderException e) {
            md = MessageDigest.getInstance(hashAlg); // [USED]
        }
        return toHex(md.digest(IMAGE)); // [USED]
    }

    static String legacyCompatChecksum() throws NoSuchAlgorithmException {
        final String algo = "MD5"; // [USED]
        return toHex(MessageDigest.getInstance(algo).digest(IMAGE)); // [USED]
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        directConstructors().forEach((k, v) -> System.out.println(k + " " + toHex(v)));
        extendableOutput().forEach((k, v) -> System.out.println(k + " " + toHex(v)));
        byName().forEach((k, v) -> System.out.println(k + " " + v));
        everythingTheRuntimeKnows().forEach(System.out::println);
        System.out.println(imageChecksum());
        System.out.println(manifestChecksum());
        System.out.println(legacyCompatChecksum());
    }
}
