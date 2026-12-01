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
 * Hybrid signer: ECDSA P-256 (classical, kept only for transition/interop)
 * co-signed with ML-DSA-65 (FIPS 204, post-quantum). A hybrid signature is
 * valid only if BOTH component signatures verify.
 */
public class EcSigner {

    private static final String PQC_PROVIDER = "BC"; // Bouncy Castle 1.79+ (ML-DSA)
    private static final String CLASSICAL_SIG_ALG = "SHA256withECDSA";
    private static final String PQC_SIG_ALG = "ML-DSA"; // parameter set (ML-DSA-65) taken from the key

    static {
        if (Security.getProvider(PQC_PROVIDER) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Hybrid key pair: classical EC P-256 + post-quantum ML-DSA-65. */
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

    public HybridKeyPair generateKeyPair() throws Exception {
        // Classical half of the hybrid (transition only; quantum-vulnerable on its own).
        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
        ecKpg.initialize(new ECGenParameterSpec("secp256r1"));
        // Post-quantum half: ML-DSA-65 (FIPS 204).
        KeyPairGenerator pqcKpg = KeyPairGenerator.getInstance("ML-DSA", PQC_PROVIDER);
        pqcKpg.initialize(MLDSAParameterSpec.ml_dsa_65);
        return new HybridKeyPair(ecKpg.generateKeyPair(), pqcKpg.generateKeyPair());
    }

    public byte[] sign(HybridKeyPair keys, byte[] data) throws Exception {
        return sign(keys.getClassical().getPrivate(), keys.getPqc().getPrivate(), data);
    }

    /** Produces a hybrid signature: len||ECDSA-sig||len||ML-DSA-65-sig. */
    public byte[] sign(PrivateKey ecPriv, PrivateKey mlDsaPriv, byte[] data) throws Exception {
        Signature ecdsa = Signature.getInstance(CLASSICAL_SIG_ALG); // classical co-signature (transition only)
        ecdsa.initSign(ecPriv);
        ecdsa.update(data);
        byte[] classicalSig = ecdsa.sign();

        Signature mldsa = Signature.getInstance(PQC_SIG_ALG, PQC_PROVIDER); // ML-DSA-65 co-signature
        mldsa.initSign(mlDsaPriv);
        mldsa.update(data);
        byte[] pqcSig = mldsa.sign();

        return ByteBuffer.allocate(8 + classicalSig.length + pqcSig.length)
                .putInt(classicalSig.length).put(classicalSig)
                .putInt(pqcSig.length).put(pqcSig)
                .array();
    }

    public boolean verify(HybridKeyPair keys, byte[] data, byte[] hybridSig) throws Exception {
        return verify(keys.getClassical().getPublic(), keys.getPqc().getPublic(), data, hybridSig);
    }

    /** Verifies a hybrid signature; BOTH the ECDSA and ML-DSA-65 components must be valid. */
    public boolean verify(PublicKey ecPub, PublicKey mlDsaPub, byte[] data, byte[] hybridSig) throws Exception {
        byte[] classicalSig;
        byte[] pqcSig;
        try {
            ByteBuffer buf = ByteBuffer.wrap(hybridSig);
            classicalSig = readChunk(buf);
            pqcSig = readChunk(buf);
            if (buf.hasRemaining()) {
                return false;
            }
        } catch (IllegalArgumentException e) {
            return false;
        }

        Signature ecdsa = Signature.getInstance(CLASSICAL_SIG_ALG);
        ecdsa.initVerify(ecPub);
        ecdsa.update(data);
        boolean classicalOk = ecdsa.verify(classicalSig);

        Signature mldsa = Signature.getInstance(PQC_SIG_ALG, PQC_PROVIDER);
        mldsa.initVerify(mlDsaPub);
        mldsa.update(data);
        boolean pqcOk = mldsa.verify(pqcSig);

        return classicalOk & pqcOk;
    }

    private static byte[] readChunk(ByteBuffer buf) {
        if (buf.remaining() < 4) {
            throw new IllegalArgumentException("malformed hybrid signature");
        }
        int len = buf.getInt();
        if (len < 0 || len > buf.remaining()) {
            throw new IllegalArgumentException("malformed hybrid signature");
        }
        byte[] out = new byte[len];
        buf.get(out);
        return out;
    }
}
