package com.acme.cryptoscan;

/*
 * Scenario s16 - patterns_oop
 * Integrity-service object model: strategy / factory / registry / plugin patterns, abstract base with
 * subclasses each carrying a different algorithm, interface implementations, enums with algorithm
 * properties, constructor injection, a builder with .algorithm(), annotations carrying algorithm
 * names, static initialiser, singleton, generics and a subclass that overrides its parent's algorithm.
 */

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.TreeMap;
import java.util.function.Supplier;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.SecretKeySpec;

public final class S16_PatternsOop {

    // ---- strategy interface + implementations ----------------------------------------------------
    interface DigestStrategy {
        String algorithm();

        default byte[] apply(byte[] data) throws Exception {
            return MessageDigest.getInstance(algorithm()).digest(data); // [USED]
        }
    }

    static final class Sha256Strategy implements DigestStrategy { // [USED]
        public String algorithm() { return "SHA-256"; } // [USED]
    }

    static final class Sha3Strategy implements DigestStrategy { // [USED]
        public String algorithm() { return "SHA3-256"; } // [USED]
    }

    static final class Blake2Strategy implements DigestStrategy { // [UNUSED]
        public String algorithm() { return "BLAKE2B-512"; } // [UNUSED]
    }

    // ---- abstract base + subclasses, one overriding the parent's algorithm -------------------------
    abstract static class Signer {
        protected String signatureAlgorithm() { return "SHA256withRSA"; } // [USED]

        byte[] sign(java.security.PrivateKey key, byte[] data) throws Exception {
            java.security.Signature s = java.security.Signature.getInstance(signatureAlgorithm()); // [USED]
            s.initSign(key); // [USED]
            s.update(data); // [USED]
            return s.sign(); // [USED]
        }
    }

    static class RsaSigner extends Signer {} // inherits SHA256withRSA [COMMENT]

    static class EcSigner extends Signer {
        @Override
        protected String signatureAlgorithm() { return "SHA256withECDSA"; } // [USED]
    }

    static class LegacySigner extends Signer {
        @Override
        protected String signatureAlgorithm() { return "SHA1withRSA"; } // [UNUSED]
    }

    // ---- enum with algorithm property and behaviour -----------------------------------------------------
    enum MacSuite {
        STANDARD("HmacSHA256", 32), // [USED]
        STRONG("HmacSHA512", 64), // [USED]
        LEGACY("HmacMD5", 16); // [UNUSED]

        private final String jcaName;
        private final int tagLength;

        MacSuite(String jcaName, int tagLength) {
            this.jcaName = jcaName;
            this.tagLength = tagLength;
        }

        byte[] tag(byte[] key, byte[] data) throws Exception {
            Mac mac = Mac.getInstance(jcaName); // [USED]
            mac.init(new SecretKeySpec(key, jcaName)); // [USED]
            byte[] full = mac.doFinal(data); // [USED]
            return java.util.Arrays.copyOf(full, tagLength);
        }
    }

    // ---- registry / plugin pattern ---------------------------------------------------------------------------
    static final Map<String, Supplier<DigestStrategy>> REGISTRY = new TreeMap<>();

    static {
        REGISTRY.put("sha256", Sha256Strategy::new); // [USED]
        REGISTRY.put("sha3", Sha3Strategy::new); // [USED]
        REGISTRY.put("blake2", Blake2Strategy::new); // [UNUSED]
        for (DigestStrategy plugin : ServiceLoader.load(DigestStrategy.class)) {
            REGISTRY.put(plugin.algorithm().toLowerCase(), () -> plugin); // [USED]
        }
    }

    static DigestStrategy lookup(String id) {
        return REGISTRY.get(id).get();
    }

    // ---- factory ---------------------------------------------------------------------------------------------
    static final class CipherFactory {
        static Cipher forProfile(String profile) throws Exception {
            return switch (profile) {
                case "default" -> Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
                case "legacy" -> Cipher.getInstance("AES/CBC/PKCS5Padding"); // [USED]
                case "export" -> Cipher.getInstance("DES/CBC/PKCS5Padding"); // [UNUSED]
                default -> throw new IllegalArgumentException(profile);
            };
        }
    }

    // ---- constructor injection -------------------------------------------------------------------------------
    static final class ChecksumService {
        private final DigestStrategy strategy;
        private final MacSuite macSuite;

        ChecksumService(DigestStrategy strategy, MacSuite macSuite) {
            this.strategy = strategy;
            this.macSuite = macSuite;
        }

        String checksum(byte[] data) throws Exception {
            return java.util.HexFormat.of().formatHex(strategy.apply(data)); // [USED]
        }

        byte[] authenticate(byte[] key, byte[] data) throws Exception {
            return macSuite.tag(key, data); // [USED]
        }
    }

    // ---- builder with .algorithm("...") -------------------------------------------------------------------------
    static final class EnvelopeBuilder {
        private String algorithm = "AES/GCM/NoPadding"; // [USED]
        private int keyBits = 256; // [USED]
        private byte[] key;

        EnvelopeBuilder algorithm(String algorithm) { this.algorithm = algorithm; return this; }
        EnvelopeBuilder keyBits(int keyBits) { this.keyBits = keyBits; return this; }
        EnvelopeBuilder key(byte[] key) { this.key = key; return this; }

        byte[] seal(byte[] plaintext) throws Exception {
            Cipher c = Cipher.getInstance(algorithm); // [USED]
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(java.util.Arrays.copyOf(key, keyBits / 8), "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
            return c.doFinal(plaintext); // [USED]
        }
    }

    // ---- annotations carrying algorithm names ----------------------------------------------------------------------
    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.METHOD)
    @interface Hash {
        String value();
    }

    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.FIELD)
    @interface Encrypted {
        String cipher() default "AES/GCM/NoPadding"; // [USED]
    }

    static final class AnnotatedRepository {
        @Encrypted(cipher = "AES/GCM/NoPadding") // [USED]
        String nationalId;

        @Encrypted(cipher = "ChaCha20-Poly1305") // [UNUSED]
        String notes;

        @Hash("SHA-256") // [USED]
        byte[] fingerprint(byte[] data) throws Exception {
            Method m = AnnotatedRepository.class.getDeclaredMethod("fingerprint", byte[].class);
            String algo = m.getAnnotation(Hash.class).value(); // [USED]
            return MessageDigest.getInstance(algo).digest(data); // [USED]
        }

        @Hash("MD5") // [UNUSED]
        byte[] legacyFingerprint(byte[] data) {
            return data;
        }

        byte[] sealField(String value) throws Exception {
            String cipher = AnnotatedRepository.class.getDeclaredField("nationalId").getAnnotation(Encrypted.class).cipher(); // [USED]
            return new EnvelopeBuilder().algorithm(cipher).key(new byte[32]).seal(value.getBytes(StandardCharsets.UTF_8)); // [USED]
        }
    }

    // ---- singleton with static initialiser --------------------------------------------------------------------------------
    static final class HashingSingleton {
        private static final HashingSingleton INSTANCE;
        private final MessageDigest digest;

        static {
            try {
                INSTANCE = new HashingSingleton(MessageDigest.getInstance("SHA-512")); // [USED]
            } catch (Exception e) {
                throw new ExceptionInInitializerError(e);
            }
        }

        private HashingSingleton(MessageDigest digest) { this.digest = digest; }

        static HashingSingleton get() { return INSTANCE; }

        synchronized byte[] hash(byte[] data) {
            digest.reset();
            return digest.digest(data); // [USED]
        }
    }

    // ---- generics ---------------------------------------------------------------------------------------------------------
    static final class Hashed<T> {
        final T value;
        final byte[] digest;

        Hashed(T value, DigestStrategy strategy) throws Exception {
            this.value = value;
            this.digest = strategy.apply(String.valueOf(value).getBytes(StandardCharsets.UTF_8)); // [USED]
        }
    }

    static <T> List<Hashed<T>> hashAll(List<T> values, DigestStrategy strategy) throws Exception {
        List<Hashed<T>> out = new java.util.ArrayList<>();
        for (T v : values) out.add(new Hashed<>(v, strategy)); // [USED]
        return out;
    }

    private S16_PatternsOop() {}

    public static void main(String[] args) throws Exception {
        byte[] data = "order-7781".getBytes(StandardCharsets.UTF_8);
        ChecksumService svc = new ChecksumService(lookup("sha256"), MacSuite.STRONG); // [USED]
        System.out.println(svc.checksum(data) + svc.authenticate(new byte[32], data).length);
        System.out.println(lookup("sha3").apply(data).length + MacSuite.STANDARD.tag(new byte[32], data).length); // [USED]
        System.out.println(CipherFactory.forProfile("default").getAlgorithm() + CipherFactory.forProfile("legacy").getAlgorithm());
        System.out.println(new EnvelopeBuilder().algorithm("AES/GCM/NoPadding").keyBits(128).key(new byte[32]).seal(data).length); // [USED]
        AnnotatedRepository repo = new AnnotatedRepository();
        System.out.println(repo.fingerprint(data).length + repo.sealField("123-45-6789").length);
        System.out.println(HashingSingleton.get().hash(data).length + hashAll(List.of("a", "b"), new Sha256Strategy()).size()); // [USED]
        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance("RSA"); // [USED]
        kpg.initialize(2048); // [USED]
        java.security.KeyPair rsa = kpg.generateKeyPair(); // [USED]
        System.out.println(new RsaSigner().sign(rsa.getPrivate(), data).length); // [USED]
        java.security.KeyPairGenerator ec = java.security.KeyPairGenerator.getInstance("EC"); // [USED]
        System.out.println(new EcSigner().sign(ec.generateKeyPair().getPrivate(), data).length);
    }
}
