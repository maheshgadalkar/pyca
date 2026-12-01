package com.acme.cryptoscan;

/*
 * Scenario s04 - import_styles
 * Build-cache integrity module exercising every way Java can pull in a crypto symbol: single-type
 * import, static import of one member, static wildcard import, package wildcard import, fully
 * qualified use without import, lazy reflective loading inside a method, conditional fallback,
 * provider-service lookup, MethodHandle / reflection dispatch, Supplier tables, and re-export via
 * S04_HelperDigests. Several imports are never used.
 */

import static com.acme.cryptoscan.S04_HelperDigests.RE_EXPORTED_ALG; // [USED]
import static com.acme.cryptoscan.S04_HelperDigests.blake2b256; // [UNUSED]
import static com.acme.cryptoscan.S04_HelperDigests.keccak256; // [USED]
import static com.acme.cryptoscan.S04_HelperDigests.newDigest;
import static com.acme.cryptoscan.S04_HelperDigests.sha256; // [USED]
import static com.google.common.hash.Hashing.sha384; // [USED]
import static org.apache.commons.codec.digest.DigestUtils.md5Hex; // [UNUSED]
import static org.apache.commons.codec.digest.DigestUtils.sha512Hex; // [USED]
import static org.apache.commons.codec.digest.HmacUtils.hmacSha1Hex; // [UNUSED]

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.security.Signature; // [UNUSED]
import java.security.spec.ECGenParameterSpec; // [UNUSED]
import java.util.HexFormat;
import java.util.Map;
import java.util.function.Supplier;

import javax.crypto.Cipher; // [UNUSED]
import javax.crypto.Mac; // [UNUSED]

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.digests.SHA1Digest; // [UNUSED]
import org.bouncycastle.crypto.engines.AESEngine; // [UNUSED]
import org.bouncycastle.crypto.engines.DESedeEngine; // [UNUSED]
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class S04_ImportStyles {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static final HexFormat HEX = HexFormat.of();

    private S04_ImportStyles() {}

    // ---- static imports of single members ----------------------------------
    static String viaStaticImports(byte[] blob) throws NoSuchAlgorithmException {
        byte[] a = sha256(blob); // [USED]
        byte[] b = keccak256(blob); // [USED]
        String c = sha512Hex(blob); // [USED]
        String d = sha384().hashBytes(blob).toString(); // [USED]
        MessageDigest e = newDigest(RE_EXPORTED_ALG); // [USED]
        return HEX.formatHex(a) + HEX.formatHex(b) + c + d + HEX.formatHex(e.digest(blob)); // [USED]
    }

    // ---- package wildcard import -------------------------------------------
    static byte[] viaWildcard(byte[] blob) {
        Digest d = new SHA512Digest(); // [USED]
        Digest sm3 = new SM3Digest(); // [USED]
        return concat(finish(d, blob), finish(sm3, blob)); // [USED]
    }

    // ---- fully qualified name, no import at all ----------------------------
    static byte[] viaFullyQualified(byte[] blob) {
        org.bouncycastle.crypto.Digest d = new org.bouncycastle.crypto.digests.WhirlpoolDigest(); // [USED]
        return finish(d, blob);
    }

    // ---- lazy reflective "import" inside the method -------------------------
    static byte[] viaLazyClassForName(byte[] blob) throws Exception {
        String className = "org.bouncycastle.crypto.digests.SHA3Digest"; // [USED]
        Class<?> clazz = Class.forName(className); // [USED]
        Digest d = (Digest) clazz.getConstructor(int.class).newInstance(256); // [USED]
        return finish(d, blob);
    }

    // ---- conditional load with fallback ------------------------------------
    static byte[] viaConditionalFallback(byte[] blob) throws NoSuchAlgorithmException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA3-256"); // [USED]
        } catch (NoSuchAlgorithmException olderRuntime) {
            md = MessageDigest.getInstance("SHA-256"); // [USED]
        }
        return md.digest(blob); // [USED]
    }

    static Digest viaOptionalLibrary() {
        try {
            Class<?> c = Class.forName("org.bouncycastle.crypto.digests.Blake3Digest"); // [USED]
            return (Digest) c.getConstructor().newInstance(); // [USED]
        } catch (ReflectiveOperationException bcTooOld) {
            return new SHA256Digest(); // [USED]
        }
    }

    // ---- provider service lookup -------------------------------------------
    static byte[] viaProviderService(byte[] blob) throws Exception {
        Provider bc = Security.getProvider("BC");
        Provider.Service svc = bc.getService("MessageDigest", "GOST3411"); // [USED]
        MessageDigest md = (MessageDigest) svc.newInstance(null); // [USED]
        return md.digest(blob); // [USED]
    }

    // ---- MethodHandle dispatch ---------------------------------------------
    static byte[] viaMethodHandle(byte[] blob) throws Throwable {
        MethodType type = MethodType.methodType(MessageDigest.class, String.class);
        MethodHandle getInstance = MethodHandles.lookup().findStatic(MessageDigest.class, "getInstance", type); // [USED]
        MessageDigest md = (MessageDigest) getInstance.invoke("SHA-224"); // [USED]
        return md.digest(blob); // [USED]
    }

    // ---- java.lang.reflect dispatch ----------------------------------------
    static byte[] viaReflectMethod(byte[] blob) throws Exception {
        Method m = MessageDigest.class.getMethod("getInstance", String.class); // [USED]
        MessageDigest md = (MessageDigest) m.invoke(null, "SHA-512/224"); // [USED]
        return md.digest(blob); // [USED]
    }

    // ---- function-pointer table ---------------------------------------------
    static final Map<String, Supplier<Digest>> DIGEST_TABLE = Map.of(
            "blake2s", Blake2sDigest::new, // [USED]
            "tiger", TigerDigest::new, // [USED]
            "md4", MD4Digest::new, // [UNUSED]
            "ripemd320", RIPEMD320Digest::new // [UNUSED]
    );

    static byte[] viaSupplierTable(byte[] blob) {
        byte[] a = finish(DIGEST_TABLE.get("blake2s").get(), blob); // [USED]
        byte[] b = finish(DIGEST_TABLE.get("tiger").get(), blob); // [USED]
        return concat(a, b);
    }

    private static byte[] finish(Digest d, byte[] in) {
        d.update(in, 0, in.length); // [USED]
        byte[] out = new byte[d.getDigestSize()];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    public static void main(String[] args) throws Throwable {
        byte[] blob = "build-cache/entry/0001".getBytes(StandardCharsets.UTF_8);
        System.out.println(viaStaticImports(blob));
        System.out.println(HEX.formatHex(viaWildcard(blob)));
        System.out.println(HEX.formatHex(viaFullyQualified(blob)));
        System.out.println(HEX.formatHex(viaLazyClassForName(blob)));
        System.out.println(HEX.formatHex(viaConditionalFallback(blob)));
        System.out.println(HEX.formatHex(finish(viaOptionalLibrary(), blob)));
        System.out.println(HEX.formatHex(viaProviderService(blob)));
        System.out.println(HEX.formatHex(viaMethodHandle(blob)));
        System.out.println(HEX.formatHex(viaReflectMethod(blob)));
        System.out.println(HEX.formatHex(viaSupplierTable(blob)));
    }
}
