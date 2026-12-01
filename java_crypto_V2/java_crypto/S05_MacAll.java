package com.acme.cryptoscan;

/*
 * Scenario s05 - mac_all
 * Webhook / API-request signing service. HMAC over every digest the JVM and BouncyCastle know, [COMMENT]
 * block-cipher MACs, universal-hash MACs, keyed hashes and constant-time comparison. [COMMENT]
 * MAC names appear both in JCA form and in the short lower-case form partners send on the wire.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Security;
import java.util.LinkedHashMap; // [FP]
import java.util.List;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.codec.digest.HmacAlgorithms; // [USED]
import org.apache.commons.codec.digest.HmacUtils; // [USED]
import org.bouncycastle.crypto.digests.Blake2bDigest; // [USED]
import org.bouncycastle.crypto.digests.Blake2sDigest; // [USED]
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]
import org.bouncycastle.crypto.digests.SHA512Digest; // [USED]
import org.bouncycastle.crypto.engines.AESEngine; // [USED]
import org.bouncycastle.crypto.engines.DESEngine; // [USED]
import org.bouncycastle.crypto.engines.DESedeEngine; // [USED]
import org.bouncycastle.crypto.macs.Blake3Mac; // [USED]
import org.bouncycastle.crypto.macs.CBCBlockCipherMac; // [USED]
import org.bouncycastle.crypto.macs.CMac; // [USED]
import org.bouncycastle.crypto.macs.GMac; // [USED]
import org.bouncycastle.crypto.macs.HMac; // [USED]
import org.bouncycastle.crypto.macs.ISO9797Alg3Mac; // [USED]
import org.bouncycastle.crypto.macs.KMAC; // [USED]
import org.bouncycastle.crypto.macs.Poly1305; // [USED]
import org.bouncycastle.crypto.macs.SipHash; // [USED]
import org.bouncycastle.crypto.macs.SipHash128; // [USED]
import org.bouncycastle.crypto.macs.SkeinMac; // [USED]
import org.bouncycastle.crypto.macs.Zuc128Mac; // [USED]
import org.bouncycastle.crypto.digests.Blake3Digest; // [USED]
import org.bouncycastle.crypto.modes.GCMBlockCipher; // [USED]
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;

import com.google.common.hash.Hashing;

public final class S05_MacAll {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final byte[] KEY = "webhook-signing-key-0123456789ab".getBytes(StandardCharsets.UTF_8);
    private static final byte[] KEY_16 = java.util.Arrays.copyOf(KEY, 16);
    private static final byte[] KEY_24 = java.util.Arrays.copyOf(KEY, 24);
    private static final byte[] KEY_8 = java.util.Arrays.copyOf(KEY, 8);
    private static final byte[] IV_12 = new byte[12];

    /** MAC families BouncyCastle does not ship; kept for the capability matrix only. */
    static final List<String> UNSUPPORTED_MACS = List.of("UMAC-128", "VMAC-64", "PMAC", "OMAC2", "Chaskey", "Michael-MIC"); // [UNUSED]

    private S05_MacAll() {}

    // ---- HMAC through JCA, every digest ---------------------------------- // [COMMENT]
    static final String[] JCA_HMACS = { // [USED]
            "HmacMD5", "HmacSHA1", "HmacSHA224", "HmacSHA256", "HmacSHA384", "HmacSHA512", // [USED]
            "HmacSHA512/224", "HmacSHA512/256", // [USED]
            "HmacSHA3-224", "HmacSHA3-256", "HmacSHA3-384", "HmacSHA3-512" // [USED]
    };

    static final String[] BC_HMACS = { // [USED]
            "HMACRIPEMD160", "HMACWHIRLPOOL", "HMACSM3", "HMACGOST3411", "HMACTIGER", "HMACMD4" // [USED]
    };

    static Map<String, byte[]> allJcaHmacs(byte[] payload) throws Exception { // [USED]
        Map<String, byte[]> out = new LinkedHashMap<>(); // [FP]
        for (String alg : JCA_HMACS) { // [USED]
            Mac mac = Mac.getInstance(alg); // [USED]
            mac.init(new SecretKeySpec(KEY, alg)); // [USED]
            out.put(alg, mac.doFinal(payload)); // [USED]
        }
        for (String alg : BC_HMACS) { // [USED]
            Mac mac = Mac.getInstance(alg, "BC"); // [USED]
            mac.init(new SecretKeySpec(KEY, alg)); // [USED]
            out.put(alg, mac.doFinal(payload)); // [USED]
        }
        return out;
    }

    // ---- short wire names ("sha256") converted to JCA names ---------------- // [COMMENT]
    static final Map<String, String> WIRE_TO_JCA = Map.of(
            "sha256", "HmacSHA256", // [USED]
            "sha1", "HmacSHA1", // [USED]
            "sha512", "HmacSHA512", // [USED]
            "md5", "HmacMD5" // [UNUSED]
    );

    static byte[] signForPartner(String wireAlg, byte[] payload) throws Exception {
        String jca = WIRE_TO_JCA.getOrDefault(wireAlg, "Hmac" + wireAlg.toUpperCase()); // [USED]
        Mac mac = Mac.getInstance(jca); // [USED]
        mac.init(new SecretKeySpec(KEY, jca)); // [USED]
        return mac.doFinal(payload); // [USED]
    }

    static byte[] signV1(byte[] payload) throws Exception { return signForPartner("sha256", payload); } // [USED]
    static byte[] signV0(byte[] payload) throws Exception { return signForPartner("sha1", payload); } // [USED]
    static byte[] signV2(byte[] payload) throws Exception { return signForPartner("sha512", payload); } // [USED]
    static byte[] signV3(byte[] payload) throws Exception { return signForPartner("sha3-256", payload); } // [USED]

    // ---- HMAC through BC lightweight / Commons / Guava ---------------------- // [COMMENT]
    static byte[] hmacLightweight(byte[] payload, boolean strong) { // [USED]
        HMac hmac = strong ? new HMac(new SHA512Digest()) : new HMac(new SHA256Digest()); // [USED]
        hmac.init(new KeyParameter(KEY)); // [USED]
        hmac.update(payload, 0, payload.length); // [USED]
        byte[] out = new byte[hmac.getMacSize()]; // [USED]
        hmac.doFinal(out, 0); // [USED]
        return out;
    }

    static String hmacCommons(byte[] payload) { // [USED]
        String a = HmacUtils.hmacSha256Hex(KEY, payload); // [USED]
        String b = new HmacUtils(HmacAlgorithms.HMAC_SHA_512, KEY).hmacHex(payload); // [USED]
        String c = new HmacUtils(HmacAlgorithms.HMAC_MD5, KEY).hmacHex(payload); // [USED]
        return a + b + c;
    }

    static String hmacGuava(byte[] payload) { // [USED]
        String a = Hashing.hmacSha256(KEY).hashBytes(payload).toString(); // [USED]
        String b = Hashing.hmacSha1(KEY).hashBytes(payload).toString(); // [USED]
        String c = Hashing.hmacSha512(KEY).hashBytes(payload).toString(); // [USED]
        return a + b + c;
    }

    // ---- block-cipher based MACs --------------------------------------------
    static byte[] cmacAes(byte[] payload) { // [USED]
        CMac cmac = new CMac(new AESEngine(), 128); // [USED]
        cmac.init(new KeyParameter(KEY_16)); // [USED]
        return finish(cmac, payload); // [USED]
    }

    static byte[] cmacTripleDes(byte[] payload) { // [USED]
        CMac cmac = new CMac(new DESedeEngine()); // [USED]
        cmac.init(new KeyParameter(KEY_24)); // [USED]
        return finish(cmac, payload); // [USED]
    }

    static byte[] cbcMacDes(byte[] payload) { // [USED]
        CBCBlockCipherMac mac = new CBCBlockCipherMac(new DESEngine()); // [USED]
        mac.init(new KeyParameter(KEY_8)); // [USED]
        return finish(mac, payload);
    }

    static byte[] retailMac(byte[] payload) { // [USED]
        ISO9797Alg3Mac mac = new ISO9797Alg3Mac(new DESEngine()); // [USED]
        mac.init(new KeyParameter(KEY_16)); // [USED]
        return finish(mac, payload);
    }

    static byte[] gmacAes(byte[] payload) { // [USED]
        GMac gmac = new GMac(new GCMBlockCipher(new AESEngine()), 128); // [USED]
        gmac.init(new ParametersWithIV(new KeyParameter(KEY_16), IV_12)); // [USED]
        return finish(gmac, payload); // [USED]
    }

    static byte[] aesCmacViaJca(byte[] payload) throws Exception { // [USED]
        Mac mac = Mac.getInstance("AESCMAC", "BC"); // [USED]
        mac.init(new SecretKeySpec(KEY_16, "AES")); // [USED]
        return mac.doFinal(payload); // [USED]
    }

    // ---- universal-hash MACs ------------------------------------------------ // [COMMENT]
    static byte[] poly1305(byte[] payload) { // [USED]
        Poly1305 mac = new Poly1305(); // [USED]
        mac.init(new KeyParameter(KEY)); // [USED]
        return finish(mac, payload);
    }

    static byte[] poly1305Aes(byte[] payload) { // [USED]
        Poly1305 mac = new Poly1305(new AESEngine()); // [USED]
        mac.init(new ParametersWithIV(new KeyParameter(KEY), new byte[16])); // [USED]
        return finish(mac, payload);
    }

    static byte[] kmac(byte[] payload, int strength) { // [USED]
        KMAC mac = new KMAC(strength, "acme-webhook".getBytes(StandardCharsets.UTF_8)); // [USED]
        mac.init(new KeyParameter(KEY)); // [USED]
        return finish(mac, payload);
    }

    static byte[] kmac128(byte[] payload) { return kmac(payload, 128); } // [USED]
    static byte[] kmac256(byte[] payload) { return kmac(payload, 256); } // [USED]

    static long sipHash24(byte[] payload) { // [USED]
        SipHash mac = new SipHash(2, 4); // [USED]
        mac.init(new KeyParameter(KEY_16)); // [USED]
        mac.update(payload, 0, payload.length); // [USED]
        return mac.doFinal(); // [USED]
    }

    static byte[] sipHash128(byte[] payload) { // [USED]
        SipHash128 mac = new SipHash128(); // [USED]
        mac.init(new KeyParameter(KEY_16)); // [USED]
        return finish(mac, payload);
    }

    static long sipHashGuava(byte[] payload) { // [USED]
        return Hashing.sipHash24(1L, 2L).hashBytes(payload).asLong(); // [USED]
    }

    // ---- keyed hashes ---------------------------------------------------------
    static byte[] keyedBlake2b(byte[] payload) { // [USED]
        Blake2bDigest d = new Blake2bDigest(KEY, 32, null, null); // [USED]
        d.update(payload, 0, payload.length); // [USED]
        byte[] out = new byte[32];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    static byte[] keyedBlake2s(byte[] payload) { // [USED]
        Blake2sDigest d = new Blake2sDigest(KEY_16); // [USED]
        d.update(payload, 0, payload.length); // [USED]
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    static byte[] keyedBlake3(byte[] payload) { // [USED]
        Blake3Mac mac = new Blake3Mac(new Blake3Digest(256)); // [USED]
        mac.init(new KeyParameter(KEY)); // [USED]
        return finish(mac, payload);
    }

    static byte[] skeinMac(byte[] payload) { // [USED]
        SkeinMac mac = new SkeinMac(SkeinMac.SKEIN_512, 256); // [USED]
        mac.init(new KeyParameter(KEY)); // [USED]
        return finish(mac, payload);
    }

    static byte[] zucMac(byte[] payload) { // [USED]
        Zuc128Mac mac = new Zuc128Mac(); // [USED]
        mac.init(new ParametersWithIV(new KeyParameter(KEY_16), new byte[16])); // [USED]
        return finish(mac, payload);
    }

    private static byte[] finish(org.bouncycastle.crypto.Mac mac, byte[] payload) {
        mac.update(payload, 0, payload.length); // [USED]
        byte[] out = new byte[mac.getMacSize()];
        mac.doFinal(out, 0); // [USED]
        return out;
    }

    // ---- constant-time verification -----------------------------------------
    static boolean verify(byte[] expected, byte[] received) {
        boolean jdk = MessageDigest.isEqual(expected, received); // [USED]
        boolean bc = Arrays.constantTimeAreEqual(expected, received); // [USED]
        return jdk && bc;
    }

    public static void main(String[] args) throws Exception {
        byte[] payload = "{\"event\":\"invoice.paid\",\"id\":\"inv_1001\"}".getBytes(StandardCharsets.UTF_8);
        allJcaHmacs(payload).forEach((k, v) -> System.out.println(k + " " + v.length)); // [USED]
        System.out.println(verify(signV1(payload), signV1(payload)) + " " + signV0(payload).length);
        System.out.println(signV2(payload).length + " " + signV3(payload).length);
        System.out.println(hmacLightweight(payload, true).length + hmacCommons(payload) + hmacGuava(payload)); // [USED]
        System.out.println(cmacAes(payload).length + cmacTripleDes(payload).length + cbcMacDes(payload).length); // [USED]
        System.out.println(retailMac(payload).length + gmacAes(payload).length + aesCmacViaJca(payload).length); // [USED]
        System.out.println(poly1305(payload).length + poly1305Aes(payload).length + kmac128(payload).length + kmac256(payload).length); // [USED]
        System.out.println(sipHash24(payload) + sipHashGuava(payload) + sipHash128(payload).length); // [USED]
        System.out.println(keyedBlake2b(payload).length + keyedBlake2s(payload).length + keyedBlake3(payload).length); // [USED]
        System.out.println(skeinMac(payload).length + zucMac(payload).length); // [USED]
    }
}
