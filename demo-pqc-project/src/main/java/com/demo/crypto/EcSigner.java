package com.demo.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/** ECDSA over NIST P-256 (quantum-vulnerable). */
public class EcSigner {

    public KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1")); // EC P-256 is quantum-vulnerable
        return kpg.generateKeyPair();
    }

    public byte[] sign(PrivateKey priv, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA"); // ECDSA signature
        s.initSign(priv);
        s.update(data);
        return s.sign();
    }
}
