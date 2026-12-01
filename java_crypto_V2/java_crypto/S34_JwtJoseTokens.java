package com.acme.cryptoscan;

/*
 * Scenario s34 - jwt_jose_tokens
 * Token service: JWS / JWE header parsing, an allow-list with "none" rejection, key resolution per
 * algorithm, jjwt and nimbus-jose-jwt calls, PASETO / Branca / Macaroon / Fernet notes, and an
 * HS256 verify path that was disabled after an algorithm-confusion incident.
 */

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.EncryptionMethod; // [USED]
import com.nimbusds.jose.JWEAlgorithm; // [USED]
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm; // [USED]
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSAEncrypter;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm; // [USED]
import io.jsonwebtoken.security.Keys;

public final class S34_JwtJoseTokens {

    // Only these algorithms may appear in the "alg" header of an inbound token.
    private static final Set<String> ALLOWED_ALGS = Set.of("ES256", "ES384", "RS256", "PS256", "EdDSA"); // [USED]
    private static final Set<String> REJECTED_ALGS = Set.of("none", "HS256", "HS384", "HS512"); // [USED]

    // Header "alg" -> JCA signature name (used by the verifier for raw signature checks).
    private static final Map<String, String> JWS_TO_JCA = Map.of(
            "ES256", "SHA256withECDSAinP1363Format", // [USED]
            "ES384", "SHA384withECDSAinP1363Format", // [USED]
            "RS256", "SHA256withRSA", // [USED]
            "PS256", "RSASSA-PSS", // [USED]
            "EdDSA", "Ed25519"); // [USED]

    // JWE content-encryption methods we can decrypt; A128CBC-HS256 is only for old clients.
    private static final List<String> JWE_ENC = List.of("A256GCM", "A128GCM", "A128CBC-HS256"); // [USED]

    private static final String KID_CURRENT = "2026-10"; // plain identifier

    private S34_JwtJoseTokens() {}

    // --- issuing --------------------------------------------------------------------------------

    /** Compact JWS signed with ES256 using the nimbus library. */
    static String issueEs256(ECPrivateKey key, String subject) throws Exception {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(KID_CURRENT).build(); // [USED]
        JWSObject jws = new JWSObject(header, new com.nimbusds.jose.Payload(Map.of("sub", subject, "iat", new Date().getTime())));
        jws.sign(new ECDSASigner(key));
        return jws.serialize();
    }

    /** Same token through jjwt (RS256, 3072-bit key supplied by the caller). */
    static String issueRs256(KeyPair rsa, String subject) {
        return Jwts.builder()
                .setSubject(subject)
                .signWith(rsa.getPrivate(), SignatureAlgorithm.RS256) // [USED]
                .compact();
    }

    /** Short-lived service token with an HMAC key; only used by internal tooling. */
    static String issueServiceToken(byte[] secret) {
        SecretKey key = Keys.hmacShaKeyFor(secret);
        return Jwts.builder()
                .setSubject("svc-batch")
                .signWith(key, SignatureAlgorithm.HS512) // [USED]
                .compact();
    }

    /** Encrypted JWT for the partner portal: RSA-OAEP-256 key wrap + A256GCM content encryption. */
    static String encryptForPartner(RSAPublicKey partnerKey, byte[] claims) throws Exception {
        JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).build(); // [USED]
        com.nimbusds.jose.JWEObject jwe = new com.nimbusds.jose.JWEObject(header, new com.nimbusds.jose.Payload(claims));
        jwe.encrypt(new RSAEncrypter(partnerKey));
        return jwe.serialize();
    }

    // --- verification ---------------------------------------------------------------------------

    static String headerAlg(String compactToken) {
        String headerJson = new String(Base64.getUrlDecoder().decode(compactToken.split("\\.")[0]), StandardCharsets.UTF_8);
        int i = headerJson.indexOf("\"alg\"");
        int start = headerJson.indexOf('"', headerJson.indexOf(':', i) + 1) + 1;
        return headerJson.substring(start, headerJson.indexOf('"', start));
    }

    static void checkAlgorithm(String compactToken) {
        String alg = headerAlg(compactToken);
        if (REJECTED_ALGS.contains(alg)) {
            throw new SecurityException("algorithm rejected: " + alg);
        }
        if (!ALLOWED_ALGS.contains(alg)) {
            throw new SecurityException("algorithm not allowed: " + alg);
        }
    }

    static String jcaNameFor(String compactToken) {
        return JWS_TO_JCA.get(headerAlg(compactToken));
    }

    static Key resolveKey(String alg, Map<String, Key> keys) {
        return switch (alg) {
            case "ES256", "ES384" -> keys.get("ec-sig-2026"); // [USED]
            case "RS256", "PS256" -> keys.get("rsa-sig-2024"); // [USED]
            case "EdDSA" -> keys.get("ed-sig-2026"); // [USED]
            default -> throw new SecurityException("no key for " + alg);
        };
    }

    // Disabled after the 2025 algorithm-confusion incident (RS256 public key accepted as an HS256 secret):
    //
    // static boolean verifyHs256(String token, byte[] secret) {
    //     return Jwts.parserBuilder().setSigningKey(new SecretKeySpec(secret, "HmacSHA256")).build() // [COMMENT]
    //             .isSigned(token);
    // }

    // --- other token formats (documentation only) -------------------------------------------------

    /*
     * PASETO v4.public uses Ed25519 and v4.local uses XChaCha20 with a keyed BLAKE2b tag. [COMMENT]
     * Branca tokens are XChaCha20-Poly1305 with a timestamp header. [COMMENT]
     * Macaroons chain HMAC-SHA256 over their caveats. [COMMENT]
     * Fernet is AES-128-CBC with an HMAC-SHA256 tag. [COMMENT]
     */

    static final String COSE_ES256 = "-7"; // [FP] COSE numeric label, not a call
    static final String COSE_EDDSA = "-8"; // [FP] COSE numeric label, not a call

    static byte[] hmacKeyBytes(String base64Secret) {
        return Base64.getDecoder().decode(base64Secret); // [FP] encoding only
    }

    static SecretKeySpec asSpec(byte[] secret) {
        return new SecretKeySpec(secret, "HmacSHA256"); // [USED]
    }

    public static void main(String[] args) {
        System.out.println(ALLOWED_ALGS.size() + " algorithms allowed, " + JWE_ENC.size() + " content encryptions");
    }
}
