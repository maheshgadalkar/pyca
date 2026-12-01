package com.demo.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;

/**
 * Hybrid X25519 + ML-KEM-768 (FIPS 203) key transport.
 * Replaces quantum-vulnerable RSA-2048 / RSA-OAEP key transport: session keys are wrapped with
 * AES-256-GCM under a KEK = HKDF-SHA256(ssX25519 || ssMlKem768), so the wrap stays secure
 * as long as either the classical or the post-quantum component remains unbroken.
 * (Class name kept for API compatibility.)
 */
public class RsaService {

    private static final String PQC_PROVIDER = "BCPQC"; // Bouncy Castle 1.79+ PQC provider
    private static final String EC_ALG = "X25519";
    private static final String KEM_ALG = "ML-KEM";
    private static final byte[] HKDF_INFO =
            "demo-pqc hybrid X25519+ML-KEM-768 key-wrap v1".getBytes(StandardCharsets.UTF_8);
    private static final int GCM_NONCE_LEN = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MAX_CHUNK_LEN = 4096;
    private static final SecureRandom RNG = new SecureRandom();

    static {
        if (Security.getProvider(PQC_PROVIDER) == null) {
            Security.addProvider(new BouncyCastlePQCProvider());
        }
    }

    /** Recipient key material: classical X25519 key pair + post-quantum ML-KEM-768 key pair. */
    public static final class HybridKeyPair {
        private final KeyPair ecKeyPair;
        private final KeyPair pqKeyPair;

        HybridKeyPair(KeyPair ecKeyPair, KeyPair pqKeyPair) {
            this.ecKeyPair = ecKeyPair;
            this.pqKeyPair = pqKeyPair;
        }

        public KeyPair getEcKeyPair() { return ecKeyPair; }
        public KeyPair getPqKeyPair() { return pqKeyPair; }
    }

    public HybridKeyPair generateKeyPair() throws Exception {
        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance(EC_ALG);
        KeyPairGenerator pqKpg = KeyPairGenerator.getInstance(KEM_ALG, PQC_PROVIDER);
        pqKpg.initialize(MLKEMParameterSpec.ml_kem_768, RNG);
        return new HybridKeyPair(ecKpg.generateKeyPair(), pqKpg.generateKeyPair());
    }

    /**
     * Wraps sessionKey for the recipient using hybrid X25519 + ML-KEM-768.
     * Output: len||ephemeralX25519Pub || len||mlKemCiphertext || nonce || AES-256-GCM(sessionKey)
     */
    public byte[] encryptSessionKey(byte[] sessionKey, PublicKey ecPub, PublicKey pqPub) throws Exception {
        // Classical component: ephemeral-static X25519
        KeyPair eph = KeyPairGenerator.getInstance(EC_ALG).generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance(EC_ALG);
        ka.init(eph.getPrivate());
        ka.doPhase(ecPub, true);
        byte[] ssEc = ka.generateSecret();

        // Post-quantum component: ML-KEM-768 encapsulation
        KeyGenerator kemGen = KeyGenerator.getInstance(KEM_ALG, PQC_PROVIDER);
        kemGen.init(new KEMGenerateSpec(pqPub, "AES", 256), RNG);
        SecretKeyWithEncapsulation enc = (SecretKeyWithEncapsulation) kemGen.generateKey();
        byte[] ssPq = enc.getEncoded();
        byte[] kemCt = enc.getEncapsulation();

        byte[] ephPub = eph.getPublic().getEncoded();
        byte[] kek = deriveKek(ssEc, ssPq, ephPub, kemCt);
        try {
            byte[] nonce = new byte[GCM_NONCE_LEN];
            RNG.nextBytes(nonce);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            byte[] wrapped = c.doFinal(sessionKey);

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            out.writeInt(ephPub.length);
            out.write(ephPub);
            out.writeInt(kemCt.length);
            out.write(kemCt);
            out.write(nonce);
            out.write(wrapped);
            out.flush();
            return bos.toByteArray();
        } finally {
            Arrays.fill(kek, (byte) 0);
            Arrays.fill(ssEc, (byte) 0);
            Arrays.fill(ssPq, (byte) 0);
        }
    }

    /** Unwraps a session key produced by {@link #encryptSessionKey(byte[], PublicKey, PublicKey)}. */
    public byte[] decryptSessionKey(byte[] blob, HybridKeyPair recipient) throws Exception {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(blob));
        byte[] ephPub = readChunk(in);
        byte[] kemCt = readChunk(in);
        byte[] nonce = new byte[GCM_NONCE_LEN];
        in.readFully(nonce);
        byte[] wrapped = in.readAllBytes();

        PublicKey eph = KeyFactory.getInstance(EC_ALG).generatePublic(new X509EncodedKeySpec(ephPub));
        KeyAgreement ka = KeyAgreement.getInstance(EC_ALG);
        ka.init(recipient.getEcKeyPair().getPrivate());
        ka.doPhase(eph, true);
        byte[] ssEc = ka.generateSecret();

        KeyGenerator kemGen = KeyGenerator.getInstance(KEM_ALG, PQC_PROVIDER);
        kemGen.init(new KEMExtractSpec(recipient.getPqKeyPair().getPrivate(), kemCt, "AES", 256));
        byte[] ssPq = kemGen.generateKey().getEncoded();

        byte[] kek = deriveKek(ssEc, ssPq, ephPub, kemCt);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            return c.doFinal(wrapped);
        } finally {
            Arrays.fill(kek, (byte) 0);
            Arrays.fill(ssEc, (byte) 0);
            Arrays.fill(ssPq, (byte) 0);
        }
    }

    private static byte[] readChunk(DataInputStream in) throws Exception {
        int len = in.readInt();
        if (len <= 0 || len > MAX_CHUNK_LEN) {
            throw new IllegalArgumentException("Malformed hybrid key-transport blob");
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    /** HKDF-SHA256 (RFC 5869): IKM = ssEc || ssPq, info bound to the transcript (ephemeral pub, KEM ciphertext). */
    private static byte[] deriveKek(byte[] ssEc, byte[] ssPq, byte[] ephPub, byte[] kemCt) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(new byte[32], "HmacSHA256")); // zero salt (HashLen)
        mac.update(ssEc);
        mac.update(ssPq);
        byte[] prk = mac.doFinal();
        try {
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(HKDF_INFO);
            mac.update(ephPub);
            mac.update(kemCt);
            mac.update((byte) 0x01);
            return mac.doFinal(); // 32 bytes -> AES-256 KEK
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }
}
