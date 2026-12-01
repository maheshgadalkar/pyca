package com.demo.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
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
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Hybrid key transport: classical X25519 ECDH + post-quantum ML-KEM-768 (FIPS 203).
 * Both shared secrets are combined with HKDF-SHA256 into a KEK that wraps the session
 * key with AES-256-GCM, so confidentiality holds as long as either primitive is unbroken.
 * Replaces the former quantum-vulnerable factoring-based key transport.
 */
public class RsaService {

    /** Bouncy Castle 1.79+ provider (ML-KEM / ML-DSA). */
    private static final String PQC_PROVIDER = BouncyCastleProvider.PROVIDER_NAME;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] HKDF_INFO =
            "demo-crypto/hybrid-x25519-mlkem768/aes256gcm/v1".getBytes(StandardCharsets.UTF_8);
    private static final int MAX_FIELD_LEN = 4096;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Recipient public material: X25519 public key + ML-KEM-768 encapsulation key. */
    public static final class HybridPublicKey {
        private final PublicKey ecdh;
        private final PublicKey mlKem;

        public HybridPublicKey(PublicKey ecdh, PublicKey mlKem) {
            this.ecdh = ecdh;
            this.mlKem = mlKem;
        }

        public PublicKey getEcdh() { return ecdh; }

        public PublicKey getMlKem() { return mlKem; }
    }

    /** Recipient key pairs for both legs of the hybrid KEM. */
    public static final class HybridKeyPair {
        private final KeyPair ecdh;
        private final KeyPair mlKem;

        public HybridKeyPair(KeyPair ecdh, KeyPair mlKem) {
            this.ecdh = ecdh;
            this.mlKem = mlKem;
        }

        public KeyPair getEcdhKeyPair() { return ecdh; }

        public KeyPair getMlKemKeyPair() { return mlKem; }

        public HybridPublicKey getPublic() {
            return new HybridPublicKey(ecdh.getPublic(), mlKem.getPublic());
        }
    }

    public HybridKeyPair generateKeyPair() throws Exception {
        // Classical leg: X25519 (retained for hybrid defence-in-depth)
        KeyPair ecdh = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        // Post-quantum leg: ML-KEM-768 (FIPS 203)
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", PQC_PROVIDER);
        kpg.initialize(MLKEMParameterSpec.ml_kem_768, RANDOM);
        return new HybridKeyPair(ecdh, kpg.generateKeyPair());
    }

    /**
     * Wraps a session key for the recipient using hybrid X25519 + ML-KEM-768.
     * Output: [ephemeral X25519 pub | ML-KEM ciphertext | GCM IV | wrapped key], each length-prefixed.
     */
    public byte[] encryptSessionKey(byte[] sessionKey, HybridPublicKey pub) throws Exception {
        // Classical leg: ephemeral-static X25519 ECDH
        KeyPair eph = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(eph.getPrivate());
        ka.doPhase(pub.getEcdh(), true);
        byte[] ssEc = ka.generateSecret();

        // Post-quantum leg: ML-KEM-768 encapsulation
        KeyGenerator kemGen = KeyGenerator.getInstance("ML-KEM", PQC_PROVIDER);
        kemGen.init(new KEMGenerateSpec(pub.getMlKem(), "AES"), RANDOM);
        SecretKeyWithEncapsulation enc = (SecretKeyWithEncapsulation) kemGen.generateKey();
        byte[] ssPq = enc.getEncoded();
        byte[] kemCt = enc.getEncapsulation();

        byte[] ephPub = eph.getPublic().getEncoded();
        byte[] kek = deriveKek(ssEc, ssPq, ephPub, kemCt);
        try {
            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            Cipher aead = Cipher.getInstance("AES/GCM/NoPadding");
            aead.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, iv));
            aead.updateAAD(HKDF_INFO);
            byte[] wrapped = aead.doFinal(sessionKey);

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream out = new DataOutputStream(bos);
            writeField(out, ephPub);
            writeField(out, kemCt);
            writeField(out, iv);
            writeField(out, wrapped);
            out.flush();
            return bos.toByteArray();
        } finally {
            Arrays.fill(ssEc, (byte) 0);
            Arrays.fill(ssPq, (byte) 0);
            Arrays.fill(kek, (byte) 0);
        }
    }

    /** Recovers a session key produced by {@link #encryptSessionKey(byte[], HybridPublicKey)}. */
    public byte[] decryptSessionKey(byte[] blob, HybridKeyPair recipient) throws Exception {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(blob));
        byte[] ephPub = readField(in);
        byte[] kemCt = readField(in);
        byte[] iv = readField(in);
        byte[] wrapped = readField(in);

        PublicKey eph = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(ephPub));
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(recipient.getEcdhKeyPair().getPrivate());
        ka.doPhase(eph, true);
        byte[] ssEc = ka.generateSecret();

        KeyGenerator kemGen = KeyGenerator.getInstance("ML-KEM", PQC_PROVIDER);
        kemGen.init(new KEMExtractSpec(recipient.getMlKemKeyPair().getPrivate(), kemCt, "AES"));
        byte[] ssPq = kemGen.generateKey().getEncoded();

        byte[] kek = deriveKek(ssEc, ssPq, ephPub, kemCt);
        try {
            Cipher aead = Cipher.getInstance("AES/GCM/NoPadding");
            aead.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, iv));
            aead.updateAAD(HKDF_INFO);
            return aead.doFinal(wrapped);
        } finally {
            Arrays.fill(ssEc, (byte) 0);
            Arrays.fill(ssPq, (byte) 0);
            Arrays.fill(kek, (byte) 0);
        }
    }

    /** KEK = HKDF-SHA256(ikm = ssEcdh || ssMlKem, info = label || ephPub || kemCt). */
    private static byte[] deriveKek(byte[] ssEc, byte[] ssPq, byte[] ephPub, byte[] kemCt) {
        byte[] ikm = concat(ssEc, ssPq);
        byte[] info = concat(HKDF_INFO, ephPub, kemCt);
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(ikm, null, info));
        byte[] kek = new byte[32];
        hkdf.generateBytes(kek, 0, kek.length);
        Arrays.fill(ikm, (byte) 0);
        return kek;
    }

    private static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    private static void writeField(DataOutputStream out, byte[] field) throws IOException {
        out.writeInt(field.length);
        out.write(field);
    }

    private static byte[] readField(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_FIELD_LEN) {
            throw new IOException("Invalid hybrid ciphertext field length: " + len);
        }
        byte[] field = new byte[len];
        in.readFully(field);
        return field;
    }
}
