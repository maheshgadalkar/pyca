package com.demo.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/** 3DES (TripleDES) encryption - disallowed by NIST SP 800-131A. */
public class TripleDesCipher {

    public byte[] encrypt(SecretKey key, byte[] iv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // 3DES is legacy
        c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    public byte[] decrypt(SecretKey key, byte[] iv, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
        return c.doFinal(data);
    }
}
