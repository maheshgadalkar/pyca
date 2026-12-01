package com.acme.cryptoscan;

/*
 * Scenario s07 - symmetric_all
 * Backup-encryption engine: block ciphers x modes x paddings x key sizes through JCE (SunJCE + BC
 * provider), BC lightweight engines for everything JCE cannot name, stream ciphers and AEAD modes.
 * Transformation strings live in variables, are concatenated, looked up in a mode->padding map,
 * taken from an enum and from configuration. Key sizes are named integer constants.
 */

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Security;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.ChaCha20ParameterSpec; // [USED]
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.modes.AEADBlockCipher;
import org.bouncycastle.crypto.modes.CCMBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.EAXBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.GCMBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.KXTSBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.OCBBlockCipher; // [USED]
import org.bouncycastle.crypto.modes.ChaCha20Poly1305; // [USED]
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.crypto.fpe.FPEFF1Engine; // [USED]
import org.bouncycastle.crypto.fpe.FPEFF3_1Engine; // [USED]
import org.bouncycastle.crypto.params.FPEParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class S07_SymmetricAll {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // ---- key sizes as named ints --------------------------------------------
    static final int KEY_BITS_AES_128 = 128; // [USED]
    static final int KEY_BITS_AES_192 = 192; // [USED]
    static final int KEY_BITS_AES_256 = 256; // [USED]
    static final int KEY_BITS_DES = 56; // [USED]
    static final int KEY_BITS_2TDEA = 112; // [USED]
    static final int KEY_BITS_3TDEA = 168; // [USED]
    static final int KEY_BITS_BLOWFISH_MAX = 448; // [USED]
    static final int KEY_BITS_RC4_EXPORT = 40; // [USED]
    static final int KEY_BITS_RC2_EFFECTIVE = 128; // [UNUSED]

    private static final SecureRandom RNG = new SecureRandom(); // [USED]
    private static final byte[] IV16 = new byte[16];
    private static final byte[] IV8 = new byte[8];
    private static final byte[] NONCE12 = new byte[12];
    private static final byte[] PLAINTEXT = "backup-chunk-000017".getBytes(StandardCharsets.UTF_8);

    private S07_SymmetricAll() {}

    // ---- transformation sources -----------------------------------------------
    static final String PRIMARY_TRANSFORMATION = "AES/GCM/NoPadding"; // [USED]
    static final String LEGACY_TRANSFORMATION = "DESede/CBC/PKCS5Padding"; // [USED]
    static final String RETIRED_TRANSFORMATION = "DES/CBC/PKCS5Padding"; // [UNUSED]

    static final Map<String, String> MODE_TO_PADDING = Map.of(
            "CBC", "PKCS5Padding", // [USED]
            "ECB", "PKCS5Padding", // [USED]
            "CTR", "NoPadding", // [USED]
            "OFB", "NoPadding", // [USED]
            "CFB", "NoPadding", // [USED]
            "PCBC", "PKCS5Padding", // [USED]
            "CFB8", "NoPadding", // [USED]
            "CTS", "NoPadding" // [USED]
    );

    enum AeadSuite {
        AES_GCM("AES/GCM/NoPadding", 12), // [USED]
        AES_CCM("AES/CCM/NoPadding", 12), // [USED]
        AES_EAX("AES/EAX/NoPadding", 16), // [USED]
        AES_OCB("AES/OCB/NoPadding", 15), // [USED]
        AES_GCM_SIV("AES/GCM-SIV/NoPadding", 12), // [USED]
        CHACHA20_POLY1305("ChaCha20-Poly1305", 12); // [USED]

        final String transformation;
        final int nonceLen;

        AeadSuite(String transformation, int nonceLen) {
            this.transformation = transformation;
            this.nonceLen = nonceLen;
        }
    }

    static final Properties CONFIG = new Properties();

    static {
        CONFIG.setProperty("backup.cipher", "Camellia/CBC/PKCS7Padding"); // [USED]
        CONFIG.setProperty("backup.cipher.fallback", "Twofish/CBC/PKCS7Padding"); // [UNUSED]
    }

    // ---- AES x modes x paddings through JCE -------------------------------- // [COMMENT]
    static byte[] aesAllModes() throws Exception { // [USED]
        byte[] acc = new byte[0];
        for (int bits : new int[]{KEY_BITS_AES_128, KEY_BITS_AES_192, KEY_BITS_AES_256}) { // [USED]
            SecretKey key = newKey("AES", bits); // [USED]
            for (Map.Entry<String, String> e : MODE_TO_PADDING.entrySet()) {
                String transformation = "AES" + "/" + e.getKey() + "/" + e.getValue(); // [USED]
                Cipher c = Cipher.getInstance(transformation, "BC"); // [USED]
                if (e.getKey().equals("ECB")) { // [USED]
                    c.init(Cipher.ENCRYPT_MODE, key); // [USED]
                } else {
                    c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(IV16)); // [USED]
                }
                acc = c.doFinal(PLAINTEXT); // [USED]
            }
        }
        return acc;
    }

    static final String[] PADDINGS = {"PKCS5Padding", "PKCS7Padding", "ISO10126Padding", "ISO7816-4Padding", "X923Padding", "ZeroBytePadding", "TBCPadding", "NoPadding"}; // [USED]

    static byte[] aesCbcEveryPadding() throws Exception { // [USED]
        SecretKey key = newKey("AES", KEY_BITS_AES_256); // [USED]
        byte[] out = null;
        for (String padding : PADDINGS) { // [USED]
            String mode = "CBC"; // [USED]
            Cipher c = Cipher.getInstance("AES/" + mode + "/" + padding, "BC"); // [USED]
            c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(IV16)); // [USED]
            out = c.doFinal(java.util.Arrays.copyOf(PLAINTEXT, 32)); // [USED]
        }
        return out;
    }

    static byte[] aesSpecialModes() throws Exception { // [USED]
        SecretKey key = newKey("AES", KEY_BITS_AES_256); // [USED]
        Cipher cfb1 = Cipher.getInstance("AES/CFB1/NoPadding", "BC"); // [USED]
        cfb1.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(IV16)); // [USED]
        Cipher cfb128 = Cipher.getInstance("AES/CFB128/NoPadding"); // [USED]
        cfb128.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(IV16)); // [USED]
        Cipher kw = Cipher.getInstance("AES/KW/NoPadding"); // [USED]
        kw.init(Cipher.WRAP_MODE, key); // [USED]
        Cipher kwp = Cipher.getInstance("AES/KWP/NoPadding"); // [USED]
        kwp.init(Cipher.WRAP_MODE, key); // [USED]
        Cipher wrap = Cipher.getInstance("AESWrap"); // [USED]
        wrap.init(Cipher.WRAP_MODE, key); // [USED]
        byte[] wrapped = wrap.wrap(newKey("AES", KEY_BITS_AES_128)); // [USED]
        return concat(cfb1.doFinal(PLAINTEXT), cfb128.doFinal(PLAINTEXT), kw.wrap(key), kwp.wrap(key), wrapped); // [USED]
    }

    // ---- AEAD from enum -----------------------------------------------------
    static byte[] aeadFromEnum(AeadSuite suite) throws Exception { // [USED]
        boolean chacha = suite == AeadSuite.CHACHA20_POLY1305; // [USED]
        SecretKey key = chacha ? newKey("ChaCha20", 256) : newKey("AES", KEY_BITS_AES_256); // [USED]
        Cipher c = Cipher.getInstance(suite.transformation, "BC"); // [USED]
        byte[] nonce = new byte[suite.nonceLen];
        RNG.nextBytes(nonce); // [USED]
        if (chacha) { // [USED]
            c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce)); // [USED]
        } else {
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce)); // [USED]
        }
        c.updateAAD("chunk-header".getBytes(StandardCharsets.UTF_8)); // [USED]
        return c.doFinal(PLAINTEXT); // [USED]
    }

    static byte[] primaryAead() throws Exception { // [USED]
        Cipher c = Cipher.getInstance(PRIMARY_TRANSFORMATION); // [USED]
        c.init(Cipher.ENCRYPT_MODE, newKey("AES", KEY_BITS_AES_256), new GCMParameterSpec(128, NONCE12)); // [USED]
        return c.doFinal(PLAINTEXT); // [USED]
    }

    // ---- DES family ------------------------------------------------------------- // [COMMENT]
    static byte[] desFamily() throws Exception { // [USED]
        Cipher legacy = Cipher.getInstance(LEGACY_TRANSFORMATION); // [USED]
        legacy.init(Cipher.ENCRYPT_MODE, newKey("DESede", KEY_BITS_3TDEA), new IvParameterSpec(IV8)); // [USED]
        Cipher twoKey = Cipher.getInstance("DESede/ECB/PKCS5Padding"); // [USED]
        twoKey.init(Cipher.ENCRYPT_MODE, newKey("DESede", KEY_BITS_2TDEA)); // [USED]
        Cipher tripleDes = Cipher.getInstance("TripleDES/CBC/PKCS5Padding", "BC"); // [USED]
        tripleDes.init(Cipher.ENCRYPT_MODE, newKey("DESede", KEY_BITS_3TDEA), new IvParameterSpec(IV8)); // [USED]
        Cipher single = Cipher.getInstance("DES/ECB/NoPadding"); // [USED]
        single.init(Cipher.ENCRYPT_MODE, newKey("DES", KEY_BITS_DES)); // [USED]
        DESedeWrapEngine wrapEngine = new DESedeWrapEngine(); // [USED]
        wrapEngine.init(true, new ParametersWithIV(new KeyParameter(new byte[24]), IV8)); // [USED]
        BlockCipher desx = new DESedeEngine(); // [USED]
        return concat(legacy.doFinal(PLAINTEXT), twoKey.doFinal(PLAINTEXT), tripleDes.doFinal(PLAINTEXT), single.doFinal(new byte[8]), new byte[desx.getBlockSize()]); // [USED]
    }

    // ---- other block ciphers via JCE provider names ------------------------
    static final List<String> BC_BLOCK_TRANSFORMATIONS = List.of(
            "Blowfish/CBC/PKCS5Padding", "Twofish/CBC/PKCS7Padding", "Serpent/CBC/PKCS7Padding", // [USED]
            "CAST5/CBC/PKCS5Padding", "CAST6/CBC/PKCS7Padding", "RC2/CBC/PKCS5Padding", // [USED]
            "RC5/CBC/PKCS5Padding", "RC6/CBC/PKCS7Padding", "IDEA/CBC/PKCS7Padding", // [USED]
            "Camellia/GCM/NoPadding", "ARIA/GCM/NoPadding", "SEED/CBC/PKCS7Padding", "SM4/CBC/PKCS7Padding", // [USED]
            "Skipjack/CBC/PKCS7Padding", "TEA/CBC/PKCS7Padding", "XTEA/CBC/PKCS7Padding", // [USED]
            "GOST28147/CBC/PKCS7Padding", "GOST3412-2015/CTR/NoPadding", "Threefish-512/CBC/NoPadding", // [USED]
            "Noekeon/CBC/PKCS7Padding", "Rijndael/CBC/PKCS7Padding", "DSTU7624/CBC/PKCS7Padding", "Shacal2/CBC/PKCS7Padding" // [USED]
    );

    static byte[] everyBcBlockCipher() throws Exception { // [USED]
        byte[] acc = new byte[0];
        for (String transformation : BC_BLOCK_TRANSFORMATIONS) { // [USED]
            String algo = transformation.substring(0, transformation.indexOf('/'));
            KeyGenerator kg = KeyGenerator.getInstance(algo, "BC"); // [USED]
            Cipher c = Cipher.getInstance(transformation, "BC"); // [USED]
            byte[] iv = new byte[c.getBlockSize()];
            if (transformation.contains("GCM")) { // [USED]
                c.init(Cipher.ENCRYPT_MODE, kg.generateKey(), new GCMParameterSpec(128, NONCE12)); // [USED]
            } else {
                c.init(Cipher.ENCRYPT_MODE, kg.generateKey(), new IvParameterSpec(iv)); // [USED]
            }
            acc = c.doFinal(PLAINTEXT); // [USED]
        }
        return acc;
    }

    // ---- lightweight engines for the rest --------------------------------------
    static final BlockCipher[] LIGHTWEIGHT_BLOCK = {
            new RijndaelEngine(256), new LEAEngine(), new DSTU7624Engine(128), new ThreefishEngine(ThreefishEngine.BLOCKSIZE_1024), // [USED]
            new ThreefishEngine(ThreefishEngine.BLOCKSIZE_256), new TnepresEngine(), new MARSEngine(), new DESExEngine(), new RC532Engine(), new RC564Engine() // [USED]
    };

    static final StreamCipher[] LIGHTWEIGHT_STREAM = {
            new RC4Engine(), new ChaChaEngine(8), new ChaChaEngine(12), new ChaCha7539Engine(), new Salsa20Engine(12), // [USED]
            new XSalsa20Engine(), new HC128Engine(), new HC256Engine(), new Grainv1Engine(), new Grain128Engine(), // [USED]
            new VMPCEngine(), new ISAACEngine(), new Zuc128Engine(), new Zuc256Engine() // [USED]
    };

    static int lightweightRoundTrip() { // [USED]
        int total = 0;
        for (BlockCipher bc : LIGHTWEIGHT_BLOCK) { // [USED]
            bc.init(true, new KeyParameter(new byte[bc.getBlockSize() == 8 ? 8 : 32])); // [USED]
            total += bc.getBlockSize();
        }
        for (StreamCipher sc : LIGHTWEIGHT_STREAM) { // [USED]
            total += sc.getAlgorithmName().length(); // [USED]
        }
        return total;
    }

    static byte[] lightweightAead() throws Exception { // [USED]
        byte[] key = new byte[32];
        RNG.nextBytes(key); // [USED]
        AEADBlockCipher[] aeads = {
                new GCMBlockCipher(new AESEngine()), new CCMBlockCipher(new AESEngine()), new EAXBlockCipher(new AESEngine()), // [USED]
                new OCBBlockCipher(new AESEngine(), new AESEngine()), new GCMSIVBlockCipher(new AESEngine()), new EAXBlockCipher(new CamelliaEngine()) // [USED]
        };
        byte[] out = new byte[0];
        for (AEADBlockCipher aead : aeads) {
            aead.init(true, new AEADParameters(new KeyParameter(key), 128, NONCE12)); // [USED]
            out = new byte[aead.getOutputSize(PLAINTEXT.length)];
            int n = aead.processBytes(PLAINTEXT, 0, PLAINTEXT.length, out, 0); // [USED]
            aead.doFinal(out, n); // [USED]
        }
        ChaCha20Poly1305 cp = new ChaCha20Poly1305(); // [USED]
        cp.init(true, new AEADParameters(new KeyParameter(key), 128, NONCE12)); // [USED]
        AsconEngine ascon = new AsconEngine(AsconEngine.AsconParameters.ascon128); // [USED]
        ascon.init(true, new ParametersWithIV(new KeyParameter(new byte[16]), new byte[16])); // [USED]
        KXTSBlockCipher xts = new KXTSBlockCipher(new AESEngine()); // [USED]
        xts.init(true, new ParametersWithIV(new KeyParameter(new byte[64]), IV16)); // [USED]
        return out;
    }

    static byte[] formatPreserving(String creditCardDigits) { // [USED]
        byte[] key = new byte[16];
        byte[] tweak = new byte[7];
        FPEFF1Engine ff1 = new FPEFF1Engine(); // [USED]
        ff1.init(true, new FPEParameters(new KeyParameter(key), 10, tweak)); // [USED]
        FPEFF3_1Engine ff3 = new FPEFF3_1Engine(); // [USED]
        ff3.init(true, new FPEParameters(new KeyParameter(key), 10, tweak)); // [USED]
        byte[] digits = creditCardDigits.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[digits.length];
        ff1.processBlock(digits, 0, digits.length, out, 0); // [USED]
        return out;
    }

    static byte[] streamCiphersJce() throws Exception { // [USED]
        Cipher rc4 = Cipher.getInstance("ARCFOUR"); // [USED]
        rc4.init(Cipher.ENCRYPT_MODE, newKey("ARCFOUR", KEY_BITS_RC4_EXPORT)); // [USED]
        Cipher chacha = Cipher.getInstance("ChaCha20"); // [USED]
        chacha.init(Cipher.ENCRYPT_MODE, newKey("ChaCha20", 256), new ChaCha20ParameterSpec(NONCE12, 1)); // [USED]
        Cipher salsa = Cipher.getInstance("Salsa20", "BC"); // [USED]
        salsa.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "Salsa20"), new IvParameterSpec(IV8)); // [USED]
        Cipher blowfish = Cipher.getInstance("Blowfish/ECB/PKCS5Padding"); // [USED]
        blowfish.init(Cipher.ENCRYPT_MODE, newKey("Blowfish", KEY_BITS_BLOWFISH_MAX)); // [USED]
        Cipher fromConfig = Cipher.getInstance(CONFIG.getProperty("backup.cipher"), "BC"); // [USED]
        fromConfig.init(Cipher.ENCRYPT_MODE, newKey("Camellia", KEY_BITS_AES_256), new IvParameterSpec(IV16)); // [USED]
        return concat(rc4.doFinal(PLAINTEXT), chacha.doFinal(PLAINTEXT), salsa.doFinal(PLAINTEXT), blowfish.doFinal(PLAINTEXT), fromConfig.doFinal(PLAINTEXT)); // [USED]
    }

    private static SecretKey newKey(String algorithm, int bits) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(algorithm); // [USED]
        kg.init(bits, RNG); // [USED]
        return kg.generateKey(); // [USED]
    }

    private static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    public static void main(String[] args) throws Exception {
        System.out.println(aesAllModes().length + aesCbcEveryPadding().length + aesSpecialModes().length); // [USED]
        for (AeadSuite s : AeadSuite.values()) System.out.println(s + " " + aeadFromEnum(s).length); // [USED]
        System.out.println(primaryAead().length + desFamily().length + everyBcBlockCipher().length); // [USED]
        System.out.println(lightweightRoundTrip() + lightweightAead().length + formatPreserving("4111111111111111").length); // [USED]
        System.out.println(streamCiphersJce().length); // [USED]
    }
}
