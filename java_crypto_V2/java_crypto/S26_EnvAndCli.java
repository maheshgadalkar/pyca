package com.acme.cryptoscan;

/*
 * Scenario s26 - env_and_cli
 * Command-line checksum / encrypt tool. Algorithms come from environment variables, system
 * properties and CLI flags, with defaults, an allow-list, a --legacy switch and an unused env var.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class S26_EnvAndCli {

    private static final String DEFAULT_DIGEST = "SHA-256"; // [USED]
    private static final String DEFAULT_MAC = "HmacSHA256"; // [USED]
    private static final String DEFAULT_CIPHER = "AES/GCM/NoPadding"; // [USED]

    private static final Set<String> DIGEST_ALLOW = Set.of("SHA-256", "SHA-384", "SHA-512", "SHA3-256"); // [USED]
    private static final Set<String> LEGACY_ONLY = Set.of("MD5", "SHA-1"); // [USED]

    // read from the environment but never consulted again
    private static final String UNUSED_ENV = System.getenv().getOrDefault("ACME_UNUSED_ALGO", "RIPEMD160"); // [UNUSED]

    private S26_EnvAndCli() {}

    static final class Options {
        String digest = DEFAULT_DIGEST;
        String mac = DEFAULT_MAC;
        String cipher = DEFAULT_CIPHER;
        boolean legacy;
        List<String> files = new ArrayList<>();
    }

    static Options parse(String[] args, Map<String, String> env) {
        Options o = new Options();
        // environment first
        o.digest = env.getOrDefault("ACME_DIGEST", o.digest);
        o.mac = env.getOrDefault("ACME_MAC", o.mac);
        o.cipher = env.getOrDefault("ACME_CIPHER", o.cipher);
        // system property overrides env
        o.digest = System.getProperty("acme.digest", o.digest);
        // CLI overrides everything
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--digest" -> o.digest = args[++i];
                case "--mac" -> o.mac = args[++i];
                case "--cipher" -> o.cipher = args[++i];
                case "--legacy" -> o.legacy = true;
                default -> o.files.add(args[i]);
            }
        }
        return o;
    }

    static void validate(Options o) {
        boolean ok = DIGEST_ALLOW.contains(o.digest) || (o.legacy && LEGACY_ONLY.contains(o.digest));
        if (!ok) {
            throw new IllegalArgumentException("digest not permitted: " + o.digest);
        }
    }

    static byte[] checksum(Options o, byte[] data) throws Exception {
        return MessageDigest.getInstance(o.digest).digest(data); // [USED]
    }

    static byte[] sign(Options o, byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance(o.mac); // [USED]
        mac.init(new SecretKeySpec(key, o.mac)); // [USED]
        return mac.doFinal(data);
    }

    static Cipher cipher(Options o) throws Exception {
        return Cipher.getInstance(o.cipher); // [USED]
    }

    public static void main(String[] args) throws Exception {
        Options o = parse(args, System.getenv());
        validate(o);
        byte[] data = "cli input".getBytes(StandardCharsets.UTF_8);
        System.out.println(o.digest + " " + checksum(o, data).length);
        System.out.println(o.mac + " " + sign(o, new byte[32], data).length);
        System.out.println(cipher(o).getAlgorithm());
    }
}
