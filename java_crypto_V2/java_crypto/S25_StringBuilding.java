package com.acme.cryptoscan;

/*
 * Scenario s25 - string_building
 * Algorithm names assembled at runtime: concatenation, String.format, replace/toUpperCase/strip,
 * substring, regex extraction from a header, int table, char arrays, reversed strings, a base64
 * encoded config value and a URL query parameter. The scanner has to resolve the final value.
 */

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class S25_StringBuilding {

    private static final byte[] KEY = new byte[32];
    private static final byte[] DATA = "payload".getBytes(StandardCharsets.UTF_8);

    private S25_StringBuilding() {}

    // 1. plain concatenation -> "HmacSHA256"
    static byte[] concatHmac() throws Exception {
        String prefix = "Hmac";
        String digest = "SHA256"; // [USED]
        String name = prefix + digest;
        Mac mac = Mac.getInstance(name); // [USED]
        mac.init(new SecretKeySpec(KEY, name)); // [USED]
        return mac.doFinal(DATA);
    }

    // 2. String.format with a bit size -> "SHA-384"
    static byte[] formatDigest(int bits) throws Exception {
        String name = String.format("SHA-%d", bits); // [USED]
        return MessageDigest.getInstance(name).digest(DATA); // [USED]
    }

    // 3. strip / replace / upper-case -> "SHA3-256"
    static byte[] normalised(String raw) throws Exception {
        String name = raw.strip().replace("_", "-").toUpperCase(); // raw comes from caller, e.g. " sha3_256 "
        return MessageDigest.getInstance(name).digest(DATA); // [USED]
    }

    static byte[] callNormalised() throws Exception {
        return normalised(" sha3_256 "); // [USED]
    }

    // 4. substring of a longer spec -> "AES"
    static Cipher cipherFromSpec() throws Exception {
        String spec = "AES/GCM/NoPadding|256|v2"; // [USED]
        String transformation = spec.substring(0, spec.indexOf('|'));
        return Cipher.getInstance(transformation); // [USED]
    }

    // 5. regex extraction from an Authorization-style header -> "ES256"
    private static final Pattern ALG = Pattern.compile("alg=([A-Za-z0-9+_-]+)");

    static String algFromHeader() {
        String header = "Bearer alg=ES256; kid=2026-10"; // [USED]
        Matcher m = ALG.matcher(header);
        return m.find() ? m.group(1) : "none";
    }

    static Signature signerForHeader() throws Exception {
        Map<String, String> jwsToJca = Map.of(
                "ES256", "SHA256withECDSA", // [USED]
                "ES384", "SHA384withECDSA", // [UNUSED]
                "RS256", "SHA256withRSA", // [UNUSED]
                "PS256", "RSASSA-PSS"); // [UNUSED]
        return Signature.getInstance(jwsToJca.get(algFromHeader())); // [USED]
    }

    // 6. int table: key size -> digest name
    private static final Map<Integer, String> BITS_TO_DIGEST = Map.of(
            256, "SHA-256", // [USED]
            384, "SHA-384", // [UNUSED]
            512, "SHA-512"); // [UNUSED]

    static byte[] byBits(int bits) throws Exception {
        return MessageDigest.getInstance(BITS_TO_DIGEST.get(bits)).digest(DATA); // [USED]
    }

    static byte[] byBits256() throws Exception {
        return byBits(256);
    }

    // 7. char array -> "MD5"  (legacy interop only)
    static byte[] fromChars() throws Exception {
        char[] c = {'M', 'D', '5'}; // [USED]
        return MessageDigest.getInstance(new String(c)).digest(DATA); // [USED]
    }

    // 8. reversed string -> "SHA-1"
    static byte[] reversed() throws Exception {
        String backwards = "1-AHS"; // [USED]
        String name = new StringBuilder(backwards).reverse().toString();
        return MessageDigest.getInstance(name).digest(DATA); // [USED]
    }

    // 9. base64-encoded config value -> "HmacSHA512"
    static byte[] fromBase64Config() throws Exception {
        String encoded = "SG1hY1NIQTUxMg=="; // [USED]
        String name = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
        Mac mac = Mac.getInstance(name); // [USED]
        mac.init(new SecretKeySpec(KEY, name)); // [USED]
        return mac.doFinal(DATA);
    }

    // 10. URL query parameter -> "SHA-512"
    static byte[] fromQuery() throws Exception {
        URI uri = URI.create("https://files.acme.example/verify?hash=SHA-512&mode=strict"); // [USED]
        String query = uri.getQuery();
        String name = null;
        for (String kv : query.split("&")) {
            String[] parts = kv.split("=", 2);
            if (parts[0].equals("hash")) {
                name = parts[1];
            }
        }
        return MessageDigest.getInstance(name).digest(DATA); // [USED]
    }

    // 11. StringBuilder assembling a JCA transformation from three pieces
    static Cipher builtTransformation() throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("AES"); // [USED]
        sb.append('/').append("CBC"); // [USED]
        sb.append('/').append("PKCS5Padding"); // [USED]
        return Cipher.getInstance(sb.toString()); // [USED]
    }

    // 12. declared name pieces that never get joined
    static final String UNJOINED_A = "Hmac"; // [UNUSED]
    static final String UNJOINED_B = "MD5"; // [UNUSED]

    public static void main(String[] args) throws Exception {
        System.out.println(concatHmac().length);
        System.out.println(formatDigest(384).length);
        System.out.println(callNormalised().length);
        System.out.println(cipherFromSpec().getAlgorithm());
        System.out.println(signerForHeader().getAlgorithm());
        System.out.println(byBits256().length);
        System.out.println(fromChars().length);
        System.out.println(reversed().length);
        System.out.println(fromBase64Config().length);
        System.out.println(fromQuery().length);
        System.out.println(builtTransformation().getAlgorithm());
    }
}
