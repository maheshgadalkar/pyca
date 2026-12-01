package com.acme.cryptoscan;

/*
 * Scenario s30 - realworld_dukpt_payment
 * Payment-terminal DUKPT (ANSI X9.24) data-key derivation and PIN-block / track-data decryption.
 * Style of a production terminal-management library: class-level DES / DESede constants, a
 * transformation string built with a StringBuilder, branching on key length, key.getAlgorithm()
 * introspection and a deep call chain where the only crypto sits at the leaf (tdesEncrypt / tdesDecrypt).
 * Most of the file is XOR and byte-array juggling with no algorithm names.
 */

import java.security.Key;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class S30_RealworldDukptPayment {

    private static final String ALG_DES = "DES"; // [USED]
    private static final String ALG_TRIPLE_DES = "DESede"; // [USED]
    private static final String DES_MODE_ECB = "ECB"; // [UNUSED]
    private static final String DES_MODE_CBC = "CBC"; // [USED]
    private static final String DES_NO_PADDING = "NoPadding"; // [USED]

    private static final byte[] KEY_MASK = {
        (byte) 0xC0, (byte) 0xC0, (byte) 0xC0, (byte) 0xC0,
        0x00, 0x00, 0x00, 0x00,
        (byte) 0xC0, (byte) 0xC0, (byte) 0xC0, (byte) 0xC0,
        0x00, 0x00, 0x00, 0x00
    };
    private static final byte[] PIN_KEY_VARIANT = {
        0x00, 0x00, 0x00, 0x00, 0x00, (byte) 0xFF, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, (byte) 0xFF, 0x00, 0x00
    };

    /** Entry point: decrypt track data sent by a terminal. */
    public static String decryptTrack(String ksnHex, String bdkHex, String cipherHex) throws Exception {
        byte[] ksn = hexToBytes(ksnHex);
        byte[] cipherText = hexToBytes(cipherHex);
        byte[] bdk = hexToBytes(bdkHex);
        byte[] ipek = deriveInitialKey(ksn, bdk);
        byte[] sessionKey = deriveSessionKey(ksn, ipek);
        return bytesToHex(tdesDecrypt(cipherText, sessionKey));
    }

    /** Entry point: derive the key used to encrypt a PIN block. */
    public static byte[] pinEncryptionKey(String ksnHex, String bdkHex) throws Exception {
        byte[] ksn = hexToBytes(ksnHex);
        byte[] ipek = deriveInitialKey(ksn, hexToBytes(bdkHex));
        byte[] key = deriveSessionKey(ksn, ipek);
        for (int i = 0; i < key.length; i++) {
            key[i] ^= PIN_KEY_VARIANT[i];
        }
        return key;
    }

    private static byte[] deriveSessionKey(byte[] ksn, byte[] ipek) throws Exception {
        byte[] key = Arrays.copyOf(ipek, 16);
        byte[] counter = new byte[3];
        counter[0] = (byte) (ksn[7] & 0x1F);
        counter[1] = ksn[8];
        counter[2] = ksn[9];

        byte[] reg = new byte[8];
        System.arraycopy(ksn, 2, reg, 0, 6);
        reg[5] &= 0xE0;

        int shift = 0x10;
        while (shift > 0) {
            if ((counter[0] & shift) > 0) {
                reg[5] |= shift;
                key = nonReversibleKeyGen(key, reg);
            }
            shift >>= 1;
        }
        shift = 0x80;
        while (shift > 0) {
            if ((counter[1] & shift) > 0) {
                reg[6] |= shift;
                key = nonReversibleKeyGen(key, reg);
            }
            shift >>= 1;
        }
        shift = 0x80;
        while (shift > 0) {
            if ((counter[2] & shift) > 0) {
                reg[7] |= shift;
                key = nonReversibleKeyGen(key, reg);
            }
            shift >>= 1;
        }

        key[5] ^= 0xFF;
        key[13] ^= 0xFF;
        return tdesEncrypt(key, key);
    }

    private static byte[] nonReversibleKeyGen(byte[] key, byte[] reg) throws Exception {
        byte[] keyLeft = Arrays.copyOf(key, 8);
        byte[] tmp = new byte[8];
        for (int i = 0; i < 8; i++) {
            tmp[i] = (byte) (reg[i] ^ key[8 + i]);
        }
        byte[] right = tdesEncrypt(tmp, keyLeft);
        for (int i = 0; i < 8; i++) {
            right[i] ^= key[8 + i];
        }

        for (int i = 0; i < 4; i++) {
            keyLeft[i] ^= (byte) 0xC0;
            key[8 + i] ^= (byte) 0xC0;
        }
        tmp = new byte[8];
        for (int i = 0; i < 8; i++) {
            tmp[i] = (byte) (reg[i] ^ key[8 + i]);
        }
        byte[] left = tdesEncrypt(tmp, keyLeft);
        for (int i = 0; i < 8; i++) {
            key[i] = (byte) (left[i] ^ key[8 + i]);
        }
        System.arraycopy(right, 0, key, 8, 8);
        return key;
    }

    private static byte[] deriveInitialKey(byte[] ksn, byte[] bdk) throws Exception {
        byte[] reg = Arrays.copyOf(ksn, 8);
        byte[] work = bdk.clone();
        reg[7] = (byte) (0xE0 & reg[7]);
        byte[] first = tdesEncrypt(reg, work);
        byte[] result = Arrays.copyOf(first, 8);
        for (int i = 0; i < work.length; i++) {
            work[i] ^= KEY_MASK[i % KEY_MASK.length];
        }
        byte[] second = tdesEncrypt(reg, work);
        byte[] out = new byte[16];
        System.arraycopy(result, 0, out, 0, 8);
        System.arraycopy(second, 0, out, 8, 8);
        return out;
    }

    // --- leaf crypto: single DES for 8-byte keys, two-key 3DES for 16-byte keys --------------------

    private static byte[] tdesEncrypt(byte[] data, byte[] key) throws Exception {
        Cipher cipher;
        if (key.length == 8) {
            cipher = Cipher.getInstance(ALG_DES); // [USED]
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, ALG_DES)); // [USED]
        } else {
            cipher = Cipher.getInstance(ALG_TRIPLE_DES); // [USED]
            byte[] k24 = new byte[24];
            System.arraycopy(key, 0, k24, 0, 16);
            System.arraycopy(key, 0, k24, 16, 8);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k24, ALG_TRIPLE_DES)); // [USED]
        }
        return cipher.doFinal(data);
    }

    private static byte[] tdesDecrypt(byte[] data, byte[] key) throws Exception {
        Key k;
        if (key.length == 8) {
            k = new SecretKeySpec(key, ALG_DES); // [USED]
        } else {
            byte[] k24 = new byte[24];
            System.arraycopy(key, 0, k24, 0, 16);
            System.arraycopy(key, 0, k24, 16, 8);
            k = new SecretKeySpec(k24, ALG_TRIPLE_DES); // [USED]
        }

        // algorithm taken from the key object at run time, then a full transformation is assembled
        String transformation;
        if (k.getAlgorithm().startsWith(ALG_DES)) {
            StringBuilder sb = new StringBuilder();
            sb.append(k.getAlgorithm()).append("/").append(DES_MODE_CBC).append("/").append(DES_NO_PADDING);
            transformation = sb.toString();
        } else {
            transformation = k.getAlgorithm();
        }

        Cipher cipher = Cipher.getInstance(transformation); // [USED]
        cipher.init(Cipher.DECRYPT_MODE, k, new IvParameterSpec(new byte[8])); // [USED]
        return cipher.doFinal(data);
    }

    // --- hex helpers (no crypto) ----------------------------------------------------------------

    static byte[] hexToBytes(String hex) {
        int n = hex.length();
        byte[] out = new byte[n / 2];
        for (int i = 0; i < n; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
}
