package com.acme.cryptoscan;

/*
 * Scenario s03 - same_api_multiple_algos
 * Artifact-repository checksum verification. ONE generic sink (hashWith -> MessageDigest.getInstance) [COMMENT]
 * is reached with many different algorithm names: in a loop, by sequential calls, through a method
 * parameter supplied from several call sites, and through a callback / functional interface.
 * The reverse is also here: a single algorithm computed through six different libraries.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.BiFunction;

import org.apache.commons.codec.digest.DigestUtils;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]
import org.bouncycastle.crypto.util.DigestFactory;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.web3j.crypto.Hash;

import com.google.common.hash.Hashing;

public final class S03_SameApiMultipleAlgos {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final HexFormat HEX = HexFormat.of();

    private S03_SameApiMultipleAlgos() {}

    // ======================================================================
    // THE single generic sink
    // ======================================================================
    static byte[] hashWith(String algorithmName, byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithmName); // [USED]
            md.update(data); // [USED]
            return md.digest(); // [USED]
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("unsupported checksum type " + algorithmName, e);
        }
    }

    // ---- 1. loop over a table ---------------------------------------------
    static final String[] MAVEN_CHECKSUM_TYPES = {"MD5", "SHA-1", "SHA-256", "SHA-512"}; // [USED]

    static List<String> mavenChecksums(byte[] artifact) {
        List<String> lines = new ArrayList<>();
        for (String type : MAVEN_CHECKSUM_TYPES) {
            lines.add(type + " " + HEX.formatHex(hashWith(type, artifact))); // [USED]
        }
        return lines;
    }

    // ---- 2. sequential calls with different literals ----------------------
    static String sequential(byte[] artifact) {
        StringBuilder sb = new StringBuilder();
        sb.append(HEX.formatHex(hashWith("SHA-224", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("SHA3-256", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("SHA3-512", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("SHA-512/256", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("MD2", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("RIPEMD160", artifact))); // [USED]
        sb.append(HEX.formatHex(hashWith("WHIRLPOOL", artifact))); // [USED]
        return sb.toString();
    }

    // ---- 3. parameter supplied from several call sites ---------------------
    static boolean verifyUpload(byte[] artifact, String expectedHex, String checksumType) {
        byte[] actual = hashWith(checksumType, artifact); // [USED]
        return MessageDigest.isEqual(actual, HEX.parseHex(expectedHex)); // [USED]
    }

    static boolean verifyFromNpmClient(byte[] artifact, String integrity) {
        return verifyUpload(artifact, integrity, "SHA-512"); // [USED]
    }

    static boolean verifyFromPypiClient(byte[] artifact, String expected) {
        return verifyUpload(artifact, expected, "SHA-256"); // [USED]
    }

    static boolean verifyFromLegacyClient(byte[] artifact, String expected) {
        return verifyUpload(artifact, expected, "MD5"); // [USED]
    }

    static boolean verifyFromGostClient(byte[] artifact, String expected) { // [USED]
        return verifyUpload(artifact, expected, "GOST3411-2012-256"); // [USED]
    }

    // ---- 4. callback / functional interface --------------------------------
    @FunctionalInterface
    interface ChecksumCallback {
        byte[] compute(String algorithm, byte[] data);
    }

    static byte[] withCallback(ChecksumCallback cb, String algorithm, byte[] data) {
        return cb.compute(algorithm, data); // [USED]
    }

    static String callbackDriven(byte[] artifact) {
        ChecksumCallback cb = S03_SameApiMultipleAlgos::hashWith; // [USED]
        BiFunction<String, byte[], byte[]> fn = (alg, d) -> hashWith(alg, d); // [USED]
        byte[] a = withCallback(cb, "SHA-384", artifact); // [USED]
        byte[] b = withCallback(cb, "SM3", artifact); // [USED]
        byte[] c = fn.apply("BLAKE2B-512", artifact); // [USED]
        byte[] d = fn.apply("SHA3-384", artifact); // [USED]
        return HEX.formatHex(a) + HEX.formatHex(b) + HEX.formatHex(c) + HEX.formatHex(d);
    }

    // ======================================================================
    // REVERSE: one algorithm, six different APIs / libraries
    // ======================================================================
    static byte[] sha256ViaJca(byte[] data) throws NoSuchAlgorithmException { // [USED]
        return MessageDigest.getInstance("SHA-256").digest(data); // [USED]
    }

    static byte[] sha256ViaJcaBcProvider(byte[] data) throws Exception { // [USED]
        return MessageDigest.getInstance("SHA-256", "BC").digest(data); // [USED]
    }

    static byte[] sha256ViaBcLightweight(byte[] data) { // [USED]
        SHA256Digest d = new SHA256Digest(); // [USED]
        d.update(data, 0, data.length); // [USED]
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    static byte[] sha256ViaBcFactory(byte[] data) { // [USED]
        org.bouncycastle.crypto.Digest d = DigestFactory.createSHA256(); // [USED]
        d.update(data, 0, data.length); // [USED]
        byte[] out = new byte[32];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    static byte[] sha256ViaOid(byte[] data) throws Exception { // [USED]
        AlgorithmIdentifier algId = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256); // [USED]
        DigestCalculator calc = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build().get(algId); // [USED]
        calc.getOutputStream().write(data); // [USED]
        return calc.getDigest(); // [USED]
    }

    static String sha256ViaCommonsCodec(byte[] data) { // [USED]
        return DigestUtils.sha256Hex(data); // [USED]
    }

    static String sha256ViaGuava(byte[] data) { // [USED]
        return Hashing.sha256().hashBytes(data).toString(); // [USED]
    }

    static byte[] sha256ViaWeb3j(byte[] data) { // [USED]
        return Hash.sha256(data); // [USED]
    }

    public static void main(String[] args) throws Exception {
        byte[] artifact = "acme-core-3.2.1.jar".getBytes(StandardCharsets.UTF_8);
        mavenChecksums(artifact).forEach(System.out::println);
        System.out.println(sequential(artifact));
        System.out.println(verifyFromNpmClient(artifact, HEX.formatHex(hashWith("SHA-512", artifact)))); // [USED]
        System.out.println(verifyFromPypiClient(artifact, "00"));
        System.out.println(verifyFromLegacyClient(artifact, "00"));
        System.out.println(verifyFromGostClient(artifact, "00")); // [USED]
        System.out.println(callbackDriven(artifact));
        System.out.println(HEX.formatHex(sha256ViaJca(artifact))); // [USED]
        System.out.println(HEX.formatHex(sha256ViaJcaBcProvider(artifact))); // [USED]
        System.out.println(HEX.formatHex(sha256ViaBcLightweight(artifact))); // [USED]
        System.out.println(HEX.formatHex(sha256ViaBcFactory(artifact))); // [USED]
        System.out.println(HEX.formatHex(sha256ViaOid(artifact))); // [USED]
        System.out.println(sha256ViaCommonsCodec(artifact)); // [USED]
        System.out.println(sha256ViaGuava(artifact)); // [USED]
        System.out.println(HEX.formatHex(sha256ViaWeb3j(artifact))); // [USED]
    }
}
