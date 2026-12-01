package com.demo.crypto;

import java.security.MessageDigest;

/** Weak message digests (MD5 / SHA-1). */
public class DigestUtil {

    public byte[] md5(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // was MD5 (broken); now SHA-256
        return md.digest(data);
    }

    public byte[] sha1(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // was SHA-1 (deprecated); now SHA-256
        return md.digest(data);
    }
}
