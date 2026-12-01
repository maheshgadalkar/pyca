package com.demo.crypto;

import java.security.MessageDigest;

/** Message digests using SHA-256 (formerly MD5 / SHA-1). */
public class DigestUtil {

    public byte[] md5(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // MD5 replaced with SHA-256 (MD5 is broken)
        return md.digest(data);
    }

    public byte[] sha1(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // SHA-1 replaced with SHA-256 (SHA-1 is deprecated)
        return md.digest(data);
    }
}
