package com.acme.cryptoscan;

/*
 * Scenario s02 - hash_variable_driven
 * Document-management fingerprinting: the digest name reaches MessageDigest.getInstance through [COMMENT]
 * single variables, arrays, maps, records, enums, class constants, default-argument overloads,
 * ternaries, switch expressions, if/else chains, concatenation, format strings, case/replace
 * normalisation, bit-size arithmetic, nested returns and lambdas. Half of every table is never selected.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

public final class S02_HashVariableDriven {

    // ---- class constants -------------------------------------------------
    static final String DEFAULT_ALGORITHM = "SHA-384"; // [USED]
    static final String DEPRECATED_ALGORITHM = "SHA-1"; // [UNUSED]
    static final String ARCHIVE_ALGORITHM = "SHA-512"; // [USED]
    static final String EXPERIMENTAL_ALGORITHM = "BLAKE3-256"; // [UNUSED]

    // ---- array: only index 0 and 1 are ever selected ----------------------
    static final String[] CANDIDATES = {
            "SHA-256", // [USED]
            "SHA3-256", // [USED]
            "WHIRLPOOL", // [UNUSED]
            "RIPEMD160", // [UNUSED]
            "TIGER", // [UNUSED]
            "SHA-224" // [UNUSED]
    };

    // ---- array: every entry is looped over ---------------------------------
    static final String[] MULTI_HASH = {"MD5", "SHA-1", "SHA-256"}; // [USED]

    // ---- list that is declared but never iterated --------------------------
    static final List<String> RETIRED = List.of("MD2", "MD4"); // [UNUSED]

    // ---- map: only "default" and "archival" are looked up ------------------
    static final Map<String, String> PROFILE_TO_DIGEST = Map.of(
            "default", "SHA-256", // [USED]
            "archival", "SHA-512", // [USED]
            "legacy", "MD5", // [UNUSED]
            "fast", "BLAKE2B-256", // [UNUSED]
            "compat", "SHA-1" // [UNUSED]
    );

    // ---- tuple-like record table -------------------------------------------
    record Profile(String name, String digestName, int outputBits) {}

    static final List<Profile> PROFILES = List.of(
            new Profile("eu-standard", "SHA-256", 256), // [USED]
            new Profile("cn-standard", "SM3", 256), // [USED]
            new Profile("ru-standard", "GOST3411-2012-256", 256), // [UNUSED]
            new Profile("old-standard", "SHA-1", 160) // [UNUSED]
    );

    // ---- enum with JCA name property ----------------------------------------
    enum DigestAlg {
        SHA256("SHA-256"), // [USED]
        SHA3_512("SHA3-512"), // [USED]
        WHIRLPOOL("WHIRLPOOL"), // [UNUSED]
        MD4("MD4"); // [UNUSED]

        final String jcaName;

        DigestAlg(String jcaName) { this.jcaName = jcaName; }
    }

    private static final HexFormat HEX = HexFormat.of();

    private S02_HashVariableDriven() {}

    // single variable
    static String fingerprint(byte[] doc) throws NoSuchAlgorithmException {
        String algorithm = "SHA-256"; // [USED]
        return hex(digest(algorithm, doc)); // [USED]
    }

    // array loop
    static String multiFingerprint(byte[] doc) throws NoSuchAlgorithmException {
        StringBuilder sb = new StringBuilder();
        for (String alg : MULTI_HASH) {
            sb.append(alg).append('=').append(hex(digest(alg, doc))).append(';'); // [USED]
        }
        return sb.toString();
    }

    // array index selection
    static byte[] primaryAndSecondary(byte[] doc) throws NoSuchAlgorithmException {
        byte[] primary = digest(CANDIDATES[0], doc); // [USED]
        byte[] secondary = digest(CANDIDATES[1], doc); // [USED]
        return concat(primary, secondary);
    }

    // map lookup
    static byte[] byProfile(byte[] doc, boolean longTerm) throws NoSuchAlgorithmException {
        String key = longTerm ? "archival" : "default";
        return digest(PROFILE_TO_DIGEST.get(key), doc); // [USED]
    }

    // record (tuple) lookup
    static byte[] byRegionProfile(byte[] doc, String region) throws NoSuchAlgorithmException {
        String wanted = region.equals("CN") ? "cn-standard" : "eu-standard";
        for (Profile p : PROFILES) {
            if (p.name().equals(wanted)) {
                return digest(p.digestName(), doc); // [USED]
            }
        }
        throw new IllegalArgumentException("no profile for " + region);
    }

    // enum
    static byte[] byEnum(byte[] doc, boolean strong) throws NoSuchAlgorithmException {
        DigestAlg alg = strong ? DigestAlg.SHA3_512 : DigestAlg.SHA256; // [USED]
        return digest(alg.jcaName, doc); // [USED]
    }

    // class constant
    static byte[] byConstant(byte[] doc) throws NoSuchAlgorithmException {
        return digest(DEFAULT_ALGORITHM, doc); // [USED]
    }

    static byte[] archive(byte[] doc) throws NoSuchAlgorithmException {
        return digest(ARCHIVE_ALGORITHM, doc); // [USED]
    }

    // default argument via overload
    static byte[] checksum(byte[] doc) throws NoSuchAlgorithmException {
        return checksum(doc, "SHA-224"); // [USED]
    }

    static byte[] checksum(byte[] doc, String digestName) throws NoSuchAlgorithmException {
        return digest(digestName, doc); // [USED]
    }

    // ternary
    static byte[] byTernary(byte[] doc, boolean fipsMode) throws NoSuchAlgorithmException {
        String hashAlg = fipsMode ? "SHA-256" : "SHA3-256"; // [USED]
        return digest(hashAlg, doc); // [USED]
    }

    // switch expression
    static byte[] bySwitch(byte[] doc, String region) throws NoSuchAlgorithmException {
        String digestName = switch (region) {
            case "CN" -> "SM3"; // [USED]
            case "RU" -> "GOST3411-2012-512"; // [USED]
            case "KR" -> "SHA-256"; // [USED]
            default -> "SHA-512"; // [USED]
        };
        return digest(digestName, doc); // [USED]
    }

    // if / else-if chain
    static byte[] byIfChain(byte[] doc, int securityLevel) throws NoSuchAlgorithmException {
        String algo;
        if (securityLevel >= 5) {
            algo = "SHA3-512"; // [USED]
        } else if (securityLevel >= 3) {
            algo = "SHA-384"; // [USED]
        } else {
            algo = "SHA-256"; // [USED]
        }
        return digest(algo, doc); // [USED]
    }

    // string concatenation
    static byte[] byConcat(byte[] doc) throws NoSuchAlgorithmException {
        String family = "SHA"; // [USED]
        String algo = family + "-" + "512/256"; // [USED]
        return digest(algo, doc); // [USED]
    }

    // format string
    static byte[] byFormat(byte[] doc, int bits) throws NoSuchAlgorithmException {
        String algo = String.format("SHA-%d", bits); // [USED]
        String sha3 = "SHA3-%d".formatted(bits); // [USED]
        return concat(digest(algo, doc), digest(sha3, doc)); // [USED]
    }

    // upper / lower / replace normalisation
    static byte[] byNormalisation(byte[] doc) throws NoSuchAlgorithmException {
        String fromConfig = "sha-256"; // [USED]
        String fromDb = "SHA_512"; // [USED]
        byte[] a = digest(fromConfig.toUpperCase(), doc); // [USED]
        byte[] b = digest(fromDb.replace("_", "-"), doc); // [USED]
        return concat(a, b);
    }

    // int bit size -> name
    static byte[] byBitSize(byte[] doc) throws NoSuchAlgorithmException {
        int bits = 384; // [USED]
        String name = "SHA-" + bits; // [USED]
        return digest(name, doc); // [USED]
    }

    // nested function return value
    static byte[] byNestedReturn(byte[] doc) throws NoSuchAlgorithmException {
        return digest(resolveName(), doc); // [USED]
    }

    private static String resolveName() {
        return innerResolve(); // [USED]
    }

    private static String innerResolve() {
        return "SHA-512/224"; // [USED]
    }

    // closures / lambdas
    static final Supplier<String> ALG_SUPPLIER = () -> "SHA3-384"; // [USED]
    static final Supplier<String> UNUSED_SUPPLIER = () -> "RIPEMD160"; // [UNUSED]
    static final Function<Integer, String> BITS_TO_NAME = bits -> "SHA-" + bits; // [USED]

    static byte[] byLambda(byte[] doc) throws NoSuchAlgorithmException {
        byte[] a = digest(ALG_SUPPLIER.get(), doc); // [USED]
        byte[] b = digest(BITS_TO_NAME.apply(512), doc); // [USED]
        return concat(a, b);
    }

    // ---- the single sink ---------------------------------------------------
    private static byte[] digest(String algorithm, byte[] data) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance(algorithm); // [USED]
        return md.digest(data); // [USED]
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    public static void main(String[] args) throws Exception {
        byte[] doc = "contract-2024-0117.pdf".getBytes(StandardCharsets.UTF_8);
        System.out.println(fingerprint(doc));
        System.out.println(multiFingerprint(doc));
        System.out.println(hex(primaryAndSecondary(doc)));
        System.out.println(hex(byProfile(doc, true)));
        System.out.println(hex(byRegionProfile(doc, "CN")));
        System.out.println(hex(byEnum(doc, true)));
        System.out.println(hex(byConstant(doc)) + hex(archive(doc)));
        System.out.println(hex(checksum(doc)) + hex(byTernary(doc, true)));
        System.out.println(hex(bySwitch(doc, "RU")) + hex(byIfChain(doc, 4)));
        System.out.println(hex(byConcat(doc)) + hex(byFormat(doc, 256)));
        System.out.println(hex(byNormalisation(doc)) + hex(byBitSize(doc)));
        System.out.println(hex(byNestedReturn(doc)) + hex(byLambda(doc)));
    }
}
