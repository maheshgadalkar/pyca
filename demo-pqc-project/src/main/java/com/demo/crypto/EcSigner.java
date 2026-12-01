package com.demo.crypto;

import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Hybrid signer: ECDSA P-256 (classical, transitional) co-signed with ML-DSA-65 (FIPS 204).
 * A hybrid signature is valid only if BOTH component signatures verify, so security holds
 * as long as either algorithm remains unbroken.
 */
public class EcSigner {

    private static final String PQC_PROVIDER = BouncyCastleProvider.PROVIDER_NAME;
    private static final String CLASSICAL_CURVE = "secp256r1";
    private static final String CLASSICAL_SIG_ALG = "SHA256withECDSA";
    private static final String PQC_SIG_ALG = "ML-DSA";

    static {
        if (Security.getProvider(PQC_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Holder for the classical (EC P-256) and post-quantum (ML-DSA-65) key pairs. */
    public static final class HybridKeyPair {
        private final KeyPair classical;
        private final KeyPair pqc;

        public HybridKeyPair(KeyPair classical, KeyPair pqc) {
            this.classical = classical;
            this.pqc = pqc;
        }

        public KeyPair getClassical() {
            return classical;
        }

        public KeyPair getPqc() {
            return pqc;
        }
    }

    /** Generates a hybrid key pair: EC P-256 (transitional) + ML-DSA-65 (FIPS 204). */
    public HybridKeyPair generateKeyPair() throws Exception {
        // Classical component: retained only for hybrid co-signing during migration
        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
        ecKpg.initialize(new ECGenParameterSpec(CLASSICAL_CURVE));
        // Post-quantum component: ML-DSA-65
        KeyPairGenerator pqcKpg = KeyPairGenerator.getInstance(PQC_SIG_ALG, PQC_PROVIDER);
        pqcKpg.initialize(MLDSAParameterSpec.ml_dsa_65);
        return new HybridKeyPair(ecKpg.generateKeyPair(), pqcKpg.generateKeyPair());
    }

    /**
     * Produces a hybrid signature: len(ecdsa) || ecdsa || len(mldsa) || mldsa
     * (lengths are 4-byte big-endian ints).
     */
    public byte[] sign(HybridKeyPair keys, byte[] data) throws Exception {
        byte[] classicalSig = signWith(CLASSICAL_SIG_ALG, null, keys.getClassical().getPrivate(), data);
        byte[] pqcSig = signWith(PQC_SIG_ALG, PQC_PROVIDER, keys.getPqc().getPrivate(), data);
        return ByteBuffer.allocate(8 + classicalSig.length + pqcSig.length)
                .putInt(classicalSig.length).put(classicalSig)
                .putInt(pqcSig.length).put(pqcSig)
                .array();
    }

    /** Verifies a hybrid signature; both the ECDSA and ML-DSA-65 components must be valid. */
    public boolean verify(PublicKey classicalPub, PublicKey pqcPub, byte[] data, byte[] hybridSig) throws Exception {
        ByteBuffer buf = ByteBuffer.wrap(hybridSig);
        byte[] classicalSig = readChunk(buf);
        byte[] pqcSig = readChunk(buf);
        if (classicalSig == null || pqcSig == null || buf.hasRemaining()) {
            return false;
        }
        boolean pqcOk = verifyWith(PQC_SIG_ALG, PQC_PROVIDER, pqcPub, data, pqcSig);
        boolean classicalOk = verifyWith(CLASSICAL_SIG_ALG, null, classicalPub, data, classicalSig);
        return pqcOk && classicalOk;
    }

    private static byte[] signWith(String alg, String provider, PrivateKey priv, byte[] data) throws Exception {
        Signature s = newSignature(alg, provider);
        s.initSign(priv);
        s.update(data);
        return s.sign();
    }

    private static boolean verifyWith(String alg, String provider, PublicKey pub, byte[] data, byte[] sig) throws Exception {
        Signature s = newSignature(alg, provider);
        s.initVerify(pub);
        s.update(data);
        try {
            return s.verify(sig);
        } catch (java.security.SignatureException e) {
            return false;
        }
    }

    private static Signature newSignature(String alg, String provider) throws Exception {
        return provider == null ? Signature.getInstance(alg) : Signature.getInstance(alg, provider);
    }

    private static byte[] readChunk(ByteBuffer buf) {
        if (buf.remaining() < 4) {
            return null;
        }
        int len = buf.getInt();
        if (len < 0 || len > buf.remaining()) {
            return null;
        }
        byte[] out = new byte[len];
        buf.get(out);
        return out;
    }
}
