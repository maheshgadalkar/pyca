package com.acme.cryptoscan;

/*
 * Scenario s15 - realistic_api_service
 * Spring Boot identity + payments REST service: registration, login with legacy-hash migration,
 * HMAC session tokens, JWT issue/verify in three algorithms, PII field encryption with a legacy [COMMENT]
 * decrypt path, webhook signing for old and new partners, upload checksums (including the S3 ETag), [COMMENT]
 * TLS server setup and a non-cryptographic rate-limit key hash.
 */

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec; // [USED]
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap; // [FP]

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.codec.digest.DigestUtils; // [USED]
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.server.Ssl;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder; // [USED]
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; // [USED]
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.google.common.hash.Hashing; // [FP]

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;

@SpringBootApplication
@RestController
public class S15_RealisticApiService {

    // ---- records ----------------------------------------------------------------------------------
    record RegisterRequest(String email, String password) {}
    record LoginRequest(String email, String password) {}
    record UserRow(String email, String passwordHash, String scheme, String encryptedPhone, String phoneScheme) {}
    record TokenPair(String session, String jwt) {}

    private static final SecureRandom RNG = new SecureRandom(); // [USED]
    private static final HexFormat HEX = HexFormat.of();
    private static final Map<String, UserRow> USERS = new ConcurrentHashMap<>(); // [FP]
    private static final Map<String, Long> RATE_BUCKETS = new ConcurrentHashMap<>(); // [FP]

    // ---- key material ----------------------------------------------------------------------------
    private final PasswordEncoder argon2 = new Argon2PasswordEncoder(16, 32, 1, 65536, 3); // [USED]
    private final PasswordEncoder bcrypt = new BCryptPasswordEncoder(12); // [USED]
    private final SecretKey sessionKey = new SecretKeySpec(randomBytes(32), "HmacSHA256"); // [USED]
    private final SecretKey hs256Key = Jwts.SIG.HS256.key().build(); // [USED]
    private final KeyPair rs256Key;
    private final KeyPair es256Key;
    private final SecretKey piiKey;
    private final SecretKey legacyPiiKey = new SecretKeySpec(new byte[16], "AES"); // [USED]

    @Value("${acme.webhook.secret:webhook-secret}")
    private String webhookSecret;

    public S15_RealisticApiService() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // [USED]
        rsa.initialize(2048, RNG); // [USED]
        this.rs256Key = rsa.generateKeyPair(); // [USED]
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // [USED]
        ec.initialize(new ECGenParameterSpec("secp256r1"), RNG); // [USED]
        this.es256Key = ec.generateKeyPair(); // [USED]
        KeyGenerator aes = KeyGenerator.getInstance("AES"); // [USED]
        aes.init(256, RNG); // [USED]
        this.piiKey = aes.generateKey(); // [USED]
    }

    public static void main(String[] args) {
        SpringApplication.run(S15_RealisticApiService.class, args);
    }

    // ---- registration ----------------------------------------------------------------------------
    @PostMapping("/api/v1/register")
    public ResponseEntity<String> register(@RequestBody RegisterRequest req) throws Exception {
        if (USERS.containsKey(req.email())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body("exists");
        }
        String hash = argon2.encode(req.password()); // [USED]
        USERS.put(req.email(), new UserRow(req.email(), hash, "argon2id", null, null)); // [USED]
        return ResponseEntity.ok("created");
    }

    // ---- login with legacy migration path --------------------------------------------------------
    @PostMapping("/api/v1/login")
    public ResponseEntity<TokenPair> login(@RequestBody LoginRequest req) throws Exception {
        UserRow row = USERS.get(req.email());
        if (row == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        boolean ok = switch (row.scheme()) {
            case "argon2id" -> argon2.matches(req.password(), row.passwordHash()); // [USED]
            case "bcrypt" -> bcrypt.matches(req.password(), row.passwordHash()); // [USED]
            case "sha1" -> legacyDigestHex("SHA-1", req.password()).equals(row.passwordHash()); // [USED]
            case "md5" -> legacyDigestHex("MD5", req.password()).equals(row.passwordHash()); // [USED]
            default -> false;
        };
        if (!ok) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        if (!row.scheme().equals("argon2id")) { // [USED]
            // transparently upgrade the stored hash on successful login
            USERS.put(row.email(), new UserRow(row.email(), argon2.encode(req.password()), "argon2id", row.encryptedPhone(), row.phoneScheme())); // [USED]
        }
        return ResponseEntity.ok(new TokenPair(sessionToken(row.email()), issueJwt(row.email(), "ES256"))); // [USED]
    }

    private static String legacyDigestHex(String algorithm, String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algorithm); // [USED]
        return HEX.formatHex(md.digest(password.getBytes(StandardCharsets.UTF_8))); // [USED]
    }

    // ---- session token: HMAC-SHA256 over subject|expiry ------------------------------------------ // [COMMENT]
    String sessionToken(String subject) throws Exception {
        String payload = subject + "|" + Instant.now().plusSeconds(3600).getEpochSecond();
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(sessionKey); // [USED]
        byte[] tag = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)); // [USED]
        return Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + HEX.formatHex(tag); // [FP]
    }

    boolean verifySessionToken(String token) throws Exception {
        String[] parts = token.split("\\.");
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]); // [FP]
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(sessionKey); // [USED]
        byte[] expected = mac.doFinal(payload); // [USED]
        return MessageDigest.isEqual(expected, HEX.parseHex(parts[1])); // [USED]
    }

    // ---- JWT: one helper, three algorithms -----------------------------------------------------------
    String issueJwt(String subject, String alg) {
        var builder = Jwts.builder().subject(subject).issuer("acme-identity").expiration(Date.from(Instant.now().plusSeconds(900)));
        return switch (alg) {
            case "HS256" -> builder.signWith(hs256Key, Jwts.SIG.HS256).compact(); // [USED]
            case "RS256" -> builder.signWith(rs256Key.getPrivate(), Jwts.SIG.RS256).compact(); // [USED]
            case "ES256" -> builder.signWith(es256Key.getPrivate(), Jwts.SIG.ES256).compact(); // [USED]
            default -> throw new IllegalArgumentException("unsupported alg " + alg);
        };
    }

    Claims verifyJwt(String token) {
        String headerJson = new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]), StandardCharsets.UTF_8); // [FP]
        if (headerJson.contains("\"none\"")) { // [USED]
            throw new SecurityException("alg=none is not accepted"); // [COMMENT]
        }
        if (headerJson.contains("\"HS256\"")) { // [USED]
            return Jwts.parser().verifyWith(hs256Key).build().parseSignedClaims(token).getPayload(); // [USED]
        }
        if (headerJson.contains("\"RS256\"")) { // [USED]
            return Jwts.parser().verifyWith(rs256Key.getPublic()).build().parseSignedClaims(token).getPayload(); // [USED]
        }
        return Jwts.parser().verifyWith(es256Key.getPublic()).build().parseSignedClaims(token).getPayload(); // [USED]
    }

    @GetMapping("/api/v1/me")
    public ResponseEntity<String> me(@RequestHeader("Authorization") String authorization) {
        String token = authorization.replace("Bearer ", "");
        return ResponseEntity.ok(verifyJwt(token).getSubject()); // [USED]
    }

    // ---- PII at rest: AES-256-GCM, legacy AES-128-CBC decrypt ------------------------------------------ // [COMMENT]
    @PostMapping("/api/v1/profile/phone")
    public ResponseEntity<String> savePhone(@RequestHeader("Authorization") String authorization, @RequestParam String phone) throws Exception {
        String subject = verifyJwt(authorization.replace("Bearer ", "")).getSubject(); // [USED]
        UserRow row = USERS.get(subject);
        String sealed = encryptPii(phone); // [USED]
        USERS.put(subject, new UserRow(row.email(), row.passwordHash(), row.scheme(), sealed, "aes-256-gcm")); // [USED]
        return ResponseEntity.ok("saved");
    }

    String encryptPii(String value) throws Exception {
        byte[] nonce = randomBytes(12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        cipher.init(Cipher.ENCRYPT_MODE, piiKey, new GCMParameterSpec(128, nonce)); // [USED]
        cipher.updateAAD("phone".getBytes(StandardCharsets.UTF_8)); // [USED]
        byte[] ct = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8)); // [USED]
        return HEX.formatHex(nonce) + ":" + HEX.formatHex(ct);
    }

    String decryptPii(UserRow row) throws Exception {
        String[] parts = row.encryptedPhone().split(":");
        if ("aes-128-cbc".equals(row.phoneScheme())) { // [USED]
            Cipher legacy = Cipher.getInstance("AES/CBC/PKCS5Padding"); // [USED]
            legacy.init(Cipher.DECRYPT_MODE, legacyPiiKey, new IvParameterSpec(HEX.parseHex(parts[0]))); // [USED]
            return new String(legacy.doFinal(HEX.parseHex(parts[1])), StandardCharsets.UTF_8); // [USED]
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        cipher.init(Cipher.DECRYPT_MODE, piiKey, new GCMParameterSpec(128, HEX.parseHex(parts[0]))); // [USED]
        cipher.updateAAD("phone".getBytes(StandardCharsets.UTF_8)); // [USED]
        return new String(cipher.doFinal(HEX.parseHex(parts[1])), StandardCharsets.UTF_8); // [USED]
    }

    // ---- webhook signatures -------------------------------------------------------------------------------
    @PostMapping("/api/v1/webhooks/test")
    public ResponseEntity<Map<String, String>> signWebhook(@RequestBody String body, @RequestParam(defaultValue = "v2") String partnerVersion) throws Exception {
        byte[] key = webhookSecret.getBytes(StandardCharsets.UTF_8);
        String algorithm = partnerVersion.equals("v1") ? "HmacSHA1" : "HmacSHA256"; // [USED]
        Mac mac = Mac.getInstance(algorithm); // [USED]
        mac.init(new SecretKeySpec(key, algorithm)); // [USED]
        String signature = HEX.formatHex(mac.doFinal(body.getBytes(StandardCharsets.UTF_8))); // [USED]
        String header = partnerVersion.equals("v1") ? "X-Acme-Signature-Sha1" : "X-Acme-Signature-256"; // [COMMENT]
        return ResponseEntity.ok(Map.of(header, signature));
    }

    // ---- uploads: SHA-256 content hash + MD5 for the S3 ETag ----------------------------------------------- // [COMMENT]
    @PostMapping("/api/v1/upload")
    public ResponseEntity<Map<String, String>> upload(@RequestParam("file") MultipartFile file) throws Exception {
        byte[] bytes = file.getBytes();
        String contentHash = DigestUtils.sha256Hex(bytes); // [USED]
        String etag = DigestUtils.md5Hex(bytes); // [USED]
        String sha1ForDedupe = HEX.formatHex(MessageDigest.getInstance("SHA-1").digest(bytes)); // [USED]
        return ResponseEntity.ok(Map.of("sha256", contentHash, "etag", etag, "sha1", sha1ForDedupe)); // [USED]
    }

    // ---- rate limiting: non-crypto key hashing ----------------------------------------------------------------
    boolean rateLimited(String clientIp, String route) {
        String bucketKey = Hashing.murmur3_32_fixed().hashString(clientIp + "|" + route, StandardCharsets.UTF_8).toString(); // [FP]
        int shard = Math.floorMod(bucketKey.hashCode(), 64); // [FP]
        long count = RATE_BUCKETS.merge(bucketKey + shard, 1L, Long::sum);
        return count > 100;
    }

    // ---- TLS server --------------------------------------------------------------------------------------------
    @Bean
    Ssl tlsSettings() {
        Ssl ssl = new Ssl();
        ssl.setEnabled(true);
        ssl.setProtocol("TLS"); // [USED]
        ssl.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"}); // [USED]
        ssl.setCiphers(new String[]{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}); // [USED]
        ssl.setKeyStoreType("PKCS12"); // [USED]
        ssl.setKeyStore("classpath:keystore.p12");
        ssl.setKeyAlias("tls");
        return ssl;
    }

    static final List<String> SUPPORTED_JWT_ALGS = List.of("HS256", "RS256", "ES256"); // [USED]

    @GetMapping("/.well-known/acme-config")
    public Map<String, Object> discovery() {
        return Map.of("jwt_algs", SUPPORTED_JWT_ALGS, "password_scheme", "argon2id", "pii_scheme", "aes-256-gcm"); // [USED]
    }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b); // [USED]
        return b;
    }
}
