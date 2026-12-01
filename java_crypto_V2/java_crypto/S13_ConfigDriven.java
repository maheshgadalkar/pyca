package com.acme.cryptoscan;

/*
 * Scenario s13 - config_driven
 * Every algorithm name arrives at runtime: .env, config/crypto.json (Jackson), config/crypto.yaml
 * (SnakeYAML), config/crypto.ini (ini4j), application.properties, environment variables, CLI args,
 * system properties, a simulated database row and a feature-flag service, with override chains.
 * Several loaded keys are read into memory but never reach a crypto API.
 */

import java.io.FileInputStream;
import java.io.FileReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.ini4j.Ini;
import org.yaml.snakeyaml.Yaml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.github.cdimascio.dotenv.Dotenv;

public final class S13_ConfigDriven {

    private final S13_RuntimeSettings settings;
    private final JsonNode json;
    private final Map<String, Object> yaml;
    private final Ini ini;
    private final Dotenv dotenv;
    private final Properties appProps = new Properties();

    @SuppressWarnings("unchecked")
    S13_ConfigDriven(Path configDir) throws Exception {
        this.json = new ObjectMapper().readTree(configDir.resolve("config/crypto.json").toFile());
        this.yaml = new Yaml().load(Files.newInputStream(configDir.resolve("config/crypto.yaml")));
        this.ini = new Ini(configDir.resolve("config/crypto.ini").toFile());
        this.dotenv = Dotenv.configure().directory(configDir.toString()).ignoreIfMissing().load();
        try (FileInputStream in = new FileInputStream(configDir.resolve("application.properties").toFile())) {
            appProps.load(in);
        }
        this.settings = new S13_RuntimeSettings(appProps, System::getenv);
    }

    // ---- .env --------------------------------------------------------------------
    byte[] digestFromDotenv(byte[] data) throws Exception { // [USED]
        String algo = dotenv.get("HASH_ALGO", "SHA-256"); // [USED]
        String unusedLegacy = dotenv.get("LEGACY_CIPHER"); // [UNUSED]
        return MessageDigest.getInstance(algo).digest(data); // [USED]
    }

    byte[] macFromDotenv(byte[] key, byte[] data) throws Exception { // [USED]
        String hmacAlg = dotenv.get("HMAC_ALG"); // [USED]
        Mac mac = Mac.getInstance(hmacAlg); // [USED]
        mac.init(new SecretKeySpec(key, hmacAlg)); // [USED]
        return mac.doFinal(data); // [USED]
    }

    byte[] kdfFromDotenv(char[] pw, byte[] salt) throws Exception { // [USED]
        String kdf = dotenv.get("KDF_ALG", "PBKDF2WithHmacSHA256"); // [USED]
        int iterations = Integer.parseInt(dotenv.get("KDF_ITERATIONS", "100000")); // [USED]
        return SecretKeyFactory.getInstance(kdf).generateSecret(new PBEKeySpec(pw, salt, iterations, 256)).getEncoded(); // [USED]
    }

    // ---- JSON --------------------------------------------------------------------
    byte[] encryptFromJson(byte[] plaintext) throws Exception { // [USED]
        String transformation = json.path("cipher").path("primary").asText(); // [USED]
        int keyBits = json.path("cipher").path("keyBits").asInt(); // [USED]
        String retired = json.path("cipher").path("retired").asText(); // [UNUSED]
        KeyGenerator kg = KeyGenerator.getInstance(transformation.substring(0, transformation.indexOf('/'))); // [USED]
        kg.init(keyBits); // [USED]
        Cipher c = Cipher.getInstance(transformation); // [USED]
        c.init(Cipher.ENCRYPT_MODE, kg.generateKey(), new GCMParameterSpec(128, new byte[12])); // [USED]
        return c.doFinal(plaintext); // [USED]
    }

    List<String> jwtAllowListFromJson() { // [USED]
        List<String> allowed = new java.util.ArrayList<>();
        json.path("signature").path("jwt").forEach(n -> allowed.add(n.asText())); // [USED]
        List<String> denied = new java.util.ArrayList<>();
        json.path("signature").path("jwtDenied").forEach(n -> denied.add(n.asText())); // [USED]
        allowed.removeAll(denied);
        return allowed;
    }

    // ---- YAML --------------------------------------------------------------------
    @SuppressWarnings("unchecked")
    byte[] signFromYaml(byte[] data) throws Exception { // [USED]
        Map<String, Object> sig = (Map<String, Object>) yaml.get("signature");
        String algorithm = (String) sig.get("licence"); // [USED]
        String curve = (String) sig.get("curve"); // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // [USED]
        kpg.initialize(new ECGenParameterSpec(curve)); // [USED]
        Signature s = Signature.getInstance(algorithm); // [USED]
        s.initSign(kpg.generateKeyPair().getPrivate()); // [USED]
        s.update(data); // [USED]
        return s.sign(); // [USED]
    }

    @SuppressWarnings("unchecked")
    byte[] legacyDecryptFromYaml(byte[] ciphertext, byte[] key) throws Exception { // [USED]
        Map<String, Object> cipher = (Map<String, Object>) yaml.get("cipher");
        String legacy = (String) cipher.get("legacyDecrypt"); // [USED]
        Cipher c = Cipher.getInstance(legacy); // [USED]
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new javax.crypto.spec.IvParameterSpec(new byte[16])); // [USED]
        return c.doFinal(ciphertext); // [USED]
    }

    @SuppressWarnings("unchecked")
    String passwordSchemeFromYaml() { // [USED]
        Map<String, Object> pw = (Map<String, Object>) yaml.get("password");
        String scheme = (String) pw.get("scheme"); // [USED]
        Map<String, Integer> argon = (Map<String, Integer>) pw.get("argon2"); // [USED]
        Integer bcryptCost = (Integer) pw.get("bcryptCost"); // [UNUSED]
        return scheme + ":" + argon.get("t") + ":" + argon.get("m") + ":" + argon.get("p"); // [USED]
    }

    // ---- INI --------------------------------------------------------------------
    byte[] fingerprintFromIni(byte[] certDer) throws Exception { // [USED]
        String fp = ini.get("digest", "fingerprint"); // [USED]
        String archival = ini.get("digest", "archival"); // [USED]
        String legacy = ini.get("digest", "legacy"); // [UNUSED]
        byte[] a = MessageDigest.getInstance(fp).digest(certDer); // [USED]
        byte[] b = MessageDigest.getInstance(archival).digest(certDer); // [USED]
        return a.length > b.length ? a : b;
    }

    String[] tlsSuitesFromIni() { // [USED]
        String suites = ini.get("tls", "suites"); // [USED]
        String legacy = ini.get("tls", "legacySuites"); // [UNUSED]
        return suites.split(",");
    }

    // ---- application.properties -------------------------------------------------
    byte[] etagFromProperties(byte[] body) throws Exception { // [USED]
        String etagAlg = appProps.getProperty("acme.storage.etag-algorithm", "MD5"); // [USED]
        String cacheHash = appProps.getProperty("acme.cache.hash-function"); // [FP]
        return MessageDigest.getInstance(etagAlg).digest(body); // [USED]
    }

    // ---- environment, system properties, CLI -------------------------------------
    byte[] digestFromOverrideChain(byte[] data) throws Exception { // [USED]
        String algo = settings.resolve("crypto.digest"); // [USED]
        return MessageDigest.getInstance(algo).digest(data); // [USED]
    }

    byte[] macFromOverrideChain(byte[] key, byte[] data) throws Exception { // [USED]
        String algo = settings.resolveOr("crypto.hmac", "HmacSHA256"); // [USED]
        Mac mac = Mac.getInstance(algo); // [USED]
        mac.init(new SecretKeySpec(key, algo)); // [USED]
        return mac.doFinal(data); // [USED]
    }

    static String algorithmFromCli(String[] args) { // [USED]
        String algo = "SHA-256"; // [USED]
        for (int i = 0; i < args.length - 1; i++) {
            if (args[i].equals("--digest")) {
                algo = args[i + 1];
            }
        }
        return algo;
    }

    byte[] digestFromSystemProperty(byte[] data) throws Exception { // [USED]
        String algo = System.getProperty("acme.digest", System.getenv().getOrDefault("HASH_ALGO", "SHA-512")); // [USED]
        return MessageDigest.getInstance(algo).digest(data); // [USED]
    }

    // ---- database row + feature flag --------------------------------------------
    byte[] encryptFromDatabaseRow(byte[] plaintext) throws Exception { // [USED]
        String transformation = settings.databaseRow("crypto.cipher"); // [USED]
        Cipher c = Cipher.getInstance(transformation); // [USED]
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
        return c.doFinal(plaintext); // [USED]
    }

    byte[] signFromFeatureFlag(byte[] data) throws Exception { // [USED]
        String pqAlg = settings.flag("pq_signatures"); // [USED]
        String jwtAlg = settings.flag("jwt_alg"); // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(pqAlg, "BC"); // [USED]
        Signature s = Signature.getInstance(pqAlg, "BC"); // [USED]
        s.initSign(kpg.generateKeyPair().getPrivate()); // [USED]
        s.update(data); // [USED]
        s.update(jwtAlg.getBytes(StandardCharsets.UTF_8)); // [USED]
        return s.sign(); // [USED]
    }

    public static void main(String[] args) throws Exception {
        S13_ConfigDriven app = new S13_ConfigDriven(Path.of("."));
        byte[] data = "customer-record-991".getBytes(StandardCharsets.UTF_8);
        byte[] key = new byte[32];
        System.out.println(app.digestFromDotenv(data).length + app.macFromDotenv(key, data).length + app.kdfFromDotenv("pw".toCharArray(), key).length); // [USED]
        System.out.println(app.encryptFromJson(data).length + app.jwtAllowListFromJson().size()); // [USED]
        System.out.println(app.signFromYaml(data).length + app.legacyDecryptFromYaml(new byte[16], key).length + app.passwordSchemeFromYaml()); // [USED]
        System.out.println(app.fingerprintFromIni(data).length + app.tlsSuitesFromIni().length + app.etagFromProperties(data).length); // [USED]
        System.out.println(app.digestFromOverrideChain(data).length + app.macFromOverrideChain(key, data).length); // [USED]
        System.out.println(MessageDigest.getInstance(algorithmFromCli(args)).digest(data).length + app.digestFromSystemProperty(data).length); // [USED]
        System.out.println(app.encryptFromDatabaseRow(data).length + app.signFromFeatureFlag(data).length); // [USED]
        try (FileReader unusedReader = new FileReader("config/crypto.json")) {
            unusedReader.read();
        }
    }
}
