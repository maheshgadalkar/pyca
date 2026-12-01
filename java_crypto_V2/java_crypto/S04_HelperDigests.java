package com.acme.cryptoscan;

/*
 * Scenario s04 (helper) - import_styles
 * Small "re-export" module: wraps BouncyCastle lightweight digests behind plain static methods and
 * exposes algorithm-name constants that S04_ImportStyles imports statically. Some wrappers and
 * constants are never referenced by anyone.
 */

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.Blake2bDigest; // [USED]
import org.bouncycastle.crypto.digests.KeccakDigest; // [USED]
import org.bouncycastle.crypto.digests.RIPEMD160Digest; // [UNUSED]
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]

public final class S04_HelperDigests {

    /** Consumed by S04_ImportStyles through a static import. */
    public static final String RE_EXPORTED_ALG = "SHA-512"; // [USED]

    /** Exported but no consumer imports it. */
    public static final String RE_EXPORTED_UNUSED = "MD5"; // [UNUSED]

    /** Provider name re-exported for consumers that want the BC implementation. */
    public static final String PREFERRED_PROVIDER = "BC";

    private S04_HelperDigests() {}

    public static byte[] sha256(byte[] input) { // [USED]
        return finish(new SHA256Digest(), input); // [USED]
    }

    public static byte[] keccak256(byte[] input) { // [USED]
        return finish(new KeccakDigest(256), input); // [USED]
    }

    /** Imported by S04_ImportStyles but never called there. */
    public static byte[] blake2b256(byte[] input) { // [UNUSED]
        return finish(new Blake2bDigest(256), input); // [UNUSED]
    }

    /** Never imported, never called. */
    public static byte[] ripemd160(byte[] input) { // [UNUSED]
        return finish(new RIPEMD160Digest(), input); // [UNUSED]
    }

    /** Generic JCA factory re-exported so callers do not import java.security themselves. */
    public static MessageDigest newDigest(String algorithmName) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance(algorithmName); // [USED]
    }

    private static byte[] finish(Digest digest, byte[] input) {
        digest.update(input, 0, input.length); // [USED]
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0); // [USED]
        return out;
    }
}
