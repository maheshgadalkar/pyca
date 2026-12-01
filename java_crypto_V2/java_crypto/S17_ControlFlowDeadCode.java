package com.acme.cryptoscan;

/*
 * Scenario s17 - control_flow_dead_code
 * Audit-log integrity module. Live crypto sits right next to crypto that can never execute: code
 * after an unconditional return, if (false) blocks, constant-false feature flags, methods nobody
 * calls, the else branch of a constant condition, catch blocks for exceptions never thrown, assert-only
 * paths and a TODO-guarded block.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.SecretKeySpec;

public final class S17_ControlFlowDeadCode {

    private static final boolean LEGACY_MODE = false;
    private static final boolean ENABLE_DOUBLE_HASH = false;
    private static final int API_VERSION = 3;
    private static final boolean DEBUG = Boolean.getBoolean("acme.debug");

    private S17_ControlFlowDeadCode() {}

    // ---- live path ---------------------------------------------------------------------------------
    static byte[] logEntryDigest(byte[] entry) throws Exception { // [USED]
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // [USED]
        return md.digest(entry); // [USED]
    }

    // ---- code after an unconditional return -----------------------------------------------------------
    static byte[] digestWithEarlyReturn(byte[] entry) throws Exception {
        if (true) {
            return MessageDigest.getInstance("SHA-512").digest(entry); // [USED]
        }
        MessageDigest md5 = MessageDigest.getInstance("MD5"); // [DEAD]
        return md5.digest(entry); // [DEAD]
    }

    // ---- if (false) ------------------------------------------------------------------------------------------
    static byte[] macEntry(byte[] key, byte[] entry) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(new SecretKeySpec(key, "HmacSHA256")); // [USED]
        if (false) {
            Mac old = Mac.getInstance("HmacMD5"); // [DEAD]
            old.init(new SecretKeySpec(key, "HmacMD5")); // [DEAD]
            return old.doFinal(entry); // [DEAD]
        }
        return mac.doFinal(entry); // [USED]
    }

    // ---- constant-false feature flag -----------------------------------------------------------------------
    static byte[] sealEntry(byte[] key, byte[] entry) throws Exception {
        if (LEGACY_MODE) {
            Cipher des = Cipher.getInstance("DESede/CBC/PKCS5Padding"); // [DEAD]
            des.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede"), new javax.crypto.spec.IvParameterSpec(new byte[8])); // [DEAD]
            return des.doFinal(entry); // [DEAD]
        }
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
        return gcm.doFinal(entry); // [USED]
    }

    static byte[] doubleHash(byte[] entry) throws Exception {
        byte[] first = MessageDigest.getInstance("SHA-256").digest(entry); // [USED]
        if (!ENABLE_DOUBLE_HASH) {
            return first;
        }
        return MessageDigest.getInstance("RIPEMD160").digest(first); // [DEAD]
    }

    // ---- unreachable else of a constant condition ---------------------------------------------------------
    static Signature signerForVersion() throws Exception {
        if (API_VERSION >= 2) {
            return Signature.getInstance("SHA256withECDSA"); // [USED]
        } else {
            return Signature.getInstance("SHA1withDSA"); // [DEAD]
        }
    }

    // ---- method that nobody calls -------------------------------------------------------------------------------
    private static byte[] retiredChecksum(byte[] entry) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // [DEAD]
        return md.digest(entry); // [DEAD]
    }

    // ---- catch block for an exception the try body never raises -------------------------------------------------
    static byte[] digestWithFallback(byte[] entry) throws Exception {
        try {
            return MessageDigest.getInstance("SHA3-256").digest(entry); // [USED]
        } catch (IllegalStateException neverThrownHere) {
            return MessageDigest.getInstance("MD2").digest(entry); // [DEAD]
        }
    }

    // ---- assert-only path (assertions disabled in production) -------------------------------------------------------
    static byte[] digestWithAssertion(byte[] entry) throws Exception {
        byte[] out = MessageDigest.getInstance("SHA-384").digest(entry); // [USED]
        assert MessageDigest.getInstance("WHIRLPOOL", "BC").digest(entry).length == 64; // [DEAD]
        return out;
    }

    // ---- debug-only path (runtime flag defaults to false but is a real runtime branch) ---------------------------------
    static byte[] digestWithDebug(byte[] entry) throws Exception {
        if (DEBUG) {
            return MessageDigest.getInstance("MD5").digest(entry); // [USED]
        }
        return MessageDigest.getInstance("SHA-256").digest(entry); // [USED]
    }

    // ---- TODO guard --------------------------------------------------------------------------------------------------------
    static byte[] futureAlgorithm(byte[] entry) throws Exception {
        boolean todoMigrated = false; // TODO flip once the HSM firmware ships
        if (todoMigrated) {
            return Signature.getInstance("ML-DSA-65", "BC").getAlgorithm().getBytes(StandardCharsets.UTF_8); // [DEAD]
        }
        return logEntryDigest(entry); // [USED]
    }

    // ---- while(true) with break, then code that is reachable ---------------------------------------------------------------
    static byte[] loopThenHash(byte[] entry) throws Exception {
        int attempts = 0;
        while (true) {
            attempts++;
            if (attempts > 3) {
                break;
            }
        }
        return MessageDigest.getInstance("SHA-224").digest(entry); // [USED]
    }

    // ---- switch with a case that no caller can select ------------------------------------------------------------------------
    static byte[] bySelector(int selector, byte[] entry) throws Exception {
        return switch (selector) {
            case 1 -> MessageDigest.getInstance("SHA-256").digest(entry); // [USED]
            case 2 -> MessageDigest.getInstance("SHA-512").digest(entry); // [USED]
            case 99 -> MessageDigest.getInstance("MD4", "BC").digest(entry); // [DEAD]
            default -> entry;
        };
    }

    public static void main(String[] args) throws Exception {
        byte[] entry = "2026-10-09T10:00:00Z user=alice action=login".getBytes(StandardCharsets.UTF_8);
        byte[] key = new byte[32];
        System.out.println(logEntryDigest(entry).length + digestWithEarlyReturn(entry).length); // [USED]
        System.out.println(macEntry(key, entry).length + sealEntry(key, entry).length + doubleHash(entry).length);
        System.out.println(signerForVersion().getAlgorithm() + digestWithFallback(entry).length);
        System.out.println(digestWithAssertion(entry).length + digestWithDebug(entry).length + futureAlgorithm(entry).length);
        System.out.println(loopThenHash(entry).length + bySelector(1, entry).length + bySelector(2, entry).length);
    }
}
