package com.demo.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.crypto.Cipher;

/** RSA-2048 key transport (quantum-vulnerable). */
public class RsaService {

    public KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048); // RSA-2048 is quantum-vulnerable (Shor's algorithm)
        return kpg.generateKeyPair();
    }

    public byte[] encryptSessionKey(byte[] sessionKey, PublicKey pub) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding"); // RSA key transport
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(sessionKey);
    }
}
