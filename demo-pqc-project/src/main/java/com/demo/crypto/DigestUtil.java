package com.demo.crypto;

import java.security.MessageDigest;

/** Weak message digests (MD5 / SHA-1). */
public class DigestUtil {

    public byte[] md5(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // MD5 is broken
        return md.digest(data);
    }

    public byte[] sha1(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // SHA-1 is deprecated
        return md.digest(data);
    }
}
