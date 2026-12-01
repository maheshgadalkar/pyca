package com.acme.cryptoscan;

/*
 * Scenario s08 - asymmetric_all
 * Licence-key signing and key-exchange service: RSA at every modulus size and padding, DSA, ECDSA on [COMMENT]
 * every curve the JVM / BC name, EdDSA variants, ECDH / XDH / finite-field DH groups, and the exotic [COMMENT]
 * schemes (ElGamal, Paillier, Schnorr, ECIES, MQV, SM2/SM9, GOST, BLS) via BouncyCastle. [COMMENT]
 * Signature-algorithm strings are paired with every digest.
 */

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec; // [USED]
import java.security.spec.MGF1ParameterSpec; // [USED]
import java.security.spec.NamedParameterSpec; // [USED]
import java.security.spec.PSSParameterSpec; // [USED]
import java.security.spec.RSAKeyGenParameterSpec; // [USED]
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.DHGenParameterSpec; // [USED]
import javax.crypto.spec.DHParameterSpec; // [USED]
import javax.crypto.spec.OAEPParameterSpec; // [USED]
import javax.crypto.spec.PSource;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.agreement.ECMQVBasicAgreement; // [USED]
import org.bouncycastle.crypto.agreement.srp.SRP6Client; // [USED]
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups; // [USED]
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]
import org.bouncycastle.crypto.engines.ElGamalEngine; // [USED]
import org.bouncycastle.crypto.engines.IESEngine; // [USED]
import org.bouncycastle.crypto.generators.ElGamalKeyPairGenerator; // [USED]
import org.bouncycastle.crypto.params.ElGamalKeyGenerationParameters; // [USED]
import org.bouncycastle.crypto.params.ElGamalParameters; // [USED]
import org.bouncycastle.crypto.signers.SM2Signer; // [USED]
import org.bouncycastle.jcajce.spec.SM2ParameterSpec; // [USED]
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.IESParameterSpec; // [USED]
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumSigner; // [UNUSED]

public final class S08_AsymmetricAll {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final SecureRandom RNG = new SecureRandom(); // [USED]
    private static final byte[] LICENCE = "licence:acme-pro:2026-12-31".getBytes(StandardCharsets.UTF_8);

    // ---- RSA sizes and exponents -------------------------------------------- // [COMMENT]
    static final int[] RSA_SIZES = {512, 1024, 2048, 3072, 4096, 7680, 8192}; // [USED]
    static final BigInteger E_3 = BigInteger.valueOf(3); // [USED]
    static final BigInteger E_F4 = RSAKeyGenParameterSpec.F4; // [USED]
    static final int RSA_ARCHIVE_BITS = 15360; // [UNUSED]

    static final String[] RSA_SIG_ALGS = { // [USED]
            "MD2withRSA", "MD5withRSA", "SHA1withRSA", "SHA224withRSA", "SHA256withRSA", "SHA384withRSA", "SHA512withRSA", // [USED]
            "SHA512/256withRSA", "SHA3-256withRSA", "SHA256withRSA/PSS", "SHA384withRSA/PSS", "SHA256withRSAandMGF1", "RIPEMD160withRSA", "NONEwithRSA" // [USED]
    };
    static final String[] RSA_CIPHER_ALGS = { // [USED]
            "RSA/ECB/PKCS1Padding", "RSA/ECB/OAEPWithSHA-1AndMGF1Padding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", // [USED]
            "RSA/ECB/OAEPWithSHA-512AndMGF1Padding", "RSA/NONE/NoPadding", "RSA/ECB/ISO9796-1Padding" // [USED]
    };

    static final Map<String, String> EC_SIG_BY_CURVE = Map.of( // [USED]
            "secp256r1", "SHA256withECDSA", // [USED]
            "secp384r1", "SHA384withECDSA", // [USED]
            "secp521r1", "SHA512withECDSA", // [USED]
            "secp256k1", "SHA256withECDSA", // [USED]
            "secp224r1", "SHA224withECDSA", // [USED]
            "secp192r1", "SHA1withECDSA", // [USED]
            "brainpoolP256r1", "SHA256withECDSA", // [USED]
            "brainpoolP384r1", "SHA384withECDSA", // [USED]
            "brainpoolP512r1", "SHA512withECDSA", // [USED]
            "sect283k1", "SHA3-256withECDSA" // [USED]
    );
    static final List<String> EXTRA_CURVES = List.of("FRP256v1", "sm2p256v1", "prime256v1", "P-256", "NIST P-384", "secp160r1", "sect233k1", "sect571r1", "brainpoolP256t1"); // [USED]
    static final List<String> LEGACY_CURVES = List.of("secp112r1", "sect163k1", "c2tnb191v1"); // [UNUSED]

    private S08_AsymmetricAll() {}

    // ---- RSA ------------------------------------------------------------------- // [COMMENT]
    static KeyPair rsaKeyPair(int bits, BigInteger e) throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // [USED]
        kpg.initialize(new RSAKeyGenParameterSpec(bits, e), RNG); // [USED]
        return kpg.generateKeyPair(); // [USED]
    }

    static int rsaEverySizeAndSignature() throws Exception { // [USED]
        int total = 0;
        for (int bits : RSA_SIZES) { // [USED]
            KeyPair kp = rsaKeyPair(bits, bits <= 1024 ? E_3 : E_F4); // [USED]
            for (String alg : RSA_SIG_ALGS) { // [USED]
                Signature s = Signature.getInstance(alg, "BC"); // [USED]
                s.initSign(kp.getPrivate(), RNG); // [USED]
                s.update(LICENCE); // [USED]
                total += s.sign().length; // [USED]
            }
        }
        return total;
    }

    static int rsaEncryptionPaddings() throws Exception { // [USED]
        KeyPair kp = rsaKeyPair(2048, E_F4); // [USED]
        int total = 0;
        for (String transformation : RSA_CIPHER_ALGS) { // [USED]
            Cipher c = Cipher.getInstance(transformation, "BC"); // [USED]
            c.init(Cipher.ENCRYPT_MODE, kp.getPublic()); // [USED]
            total += c.doFinal(new byte[16]).length; // [USED]
        }
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPPadding"); // [USED]
        OAEPParameterSpec spec = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT); // [USED]
        oaep.init(Cipher.ENCRYPT_MODE, kp.getPublic(), spec); // [USED]
        total += oaep.doFinal(LICENCE).length; // [USED]
        return total;
    }

    static byte[] rsaPssExplicit(KeyPair kp) throws Exception { // [USED]
        Signature pss = Signature.getInstance("RSASSA-PSS"); // [USED]
        pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)); // [USED]
        pss.initSign(kp.getPrivate()); // [USED]
        pss.update(LICENCE); // [USED]
        return pss.sign(); // [USED]
    }

    static byte[] rsaKem() throws Exception { // [USED]
        Cipher kem = Cipher.getInstance("RSA-KEM", "BC"); // [USED]
        kem.init(Cipher.WRAP_MODE, rsaKeyPair(3072, E_F4).getPublic()); // [USED]
        return kem.wrap(new javax.crypto.spec.SecretKeySpec(new byte[32], "AES")); // [USED]
    }

    // ---- DSA --------------------------------------------------------------------
    static int dsaAllSizes() throws Exception { // [USED]
        int total = 0;
        for (int bits : new int[]{1024, 2048, 3072}) { // [USED]
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA"); // [USED]
            kpg.initialize(bits, RNG); // [USED]
            KeyPair kp = kpg.generateKeyPair(); // [USED]
            String alg = bits == 1024 ? "SHA1withDSA" : "SHA256withDSA"; // [USED]
            Signature s = Signature.getInstance(alg); // [USED]
            s.initSign(kp.getPrivate()); // [USED]
            s.update(LICENCE); // [USED]
            total += s.sign().length; // [USED]
        }
        return total;
    }

    // ---- ECDSA on every curve ------------------------------------------------ // [COMMENT]
    static KeyPair ecKeyPair(String curveName) throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC"); // [USED]
        kpg.initialize(new ECGenParameterSpec(curveName), RNG); // [USED]
        return kpg.generateKeyPair(); // [USED]
    }

    static int ecdsaEveryCurve() throws Exception { // [USED]
        int total = 0;
        for (Map.Entry<String, String> e : EC_SIG_BY_CURVE.entrySet()) { // [USED]
            KeyPair kp = ecKeyPair(e.getKey()); // [USED]
            Signature s = Signature.getInstance(e.getValue(), "BC"); // [USED]
            s.initSign(kp.getPrivate()); // [USED]
            s.update(LICENCE); // [USED]
            total += s.sign().length; // [USED]
        }
        for (String curve : EXTRA_CURVES) { // [USED]
            total += ecKeyPair(curve).getPublic().getEncoded().length; // [USED]
        }
        Signature p1363 = Signature.getInstance("SHA256withECDSAinP1363Format"); // [USED]
        p1363.initSign(ecKeyPair("secp256r1").getPrivate()); // [USED]
        p1363.update(LICENCE); // [USED]
        Signature none = Signature.getInstance("NONEwithECDSA", "BC"); // [USED]
        none.initSign(ecKeyPair("secp256k1").getPrivate()); // [USED]
        none.update(new byte[32]); // [USED]
        return total + p1363.sign().length + none.sign().length; // [USED]
    }

    static byte[] sm2Sign() throws Exception { // [USED]
        KeyPair kp = ecKeyPair("sm2p256v1"); // [USED]
        Signature s = Signature.getInstance("SM3withSM2", "BC"); // [USED]
        s.setParameter(new SM2ParameterSpec("acme-licence@example.com".getBytes(StandardCharsets.UTF_8))); // [USED]
        s.initSign(kp.getPrivate()); // [USED]
        s.update(LICENCE); // [USED]
        SM2Signer lightweight = new SM2Signer(); // [USED]
        return s.sign(); // [USED]
    }

    static byte[] gostSign() throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC"); // [USED]
        kpg.initialize(new ECGenParameterSpec("Tc26-Gost-3410-12-256-paramSetA"), RNG); // [USED]
        KeyPair kp = kpg.generateKeyPair(); // [USED]
        Signature s = Signature.getInstance("GOST3411-2012-256withECGOST3410-2012-256", "BC"); // [USED]
        s.initSign(kp.getPrivate()); // [USED]
        s.update(LICENCE); // [USED]
        return s.sign(); // [USED]
    }

    // ---- EdDSA family ---------------------------------------------------------
    static int eddsaFamily() throws Exception { // [USED]
        int total = 0;
        for (String alg : new String[]{"Ed25519", "Ed448", "EdDSA"}) { // [USED]
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(alg); // [USED]
            if (alg.equals("EdDSA")) { // [USED]
                kpg.initialize(NamedParameterSpec.ED448); // [USED]
            }
            KeyPair kp = kpg.generateKeyPair(); // [USED]
            Signature s = Signature.getInstance(alg); // [USED]
            s.initSign(kp.getPrivate()); // [USED]
            s.update(LICENCE); // [USED]
            total += s.sign().length; // [USED]
        }
        Signature ph = Signature.getInstance("Ed25519ph", "BC"); // [USED]
        ph.initSign(KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair().getPrivate()); // [USED]
        Signature ctx = Signature.getInstance("Ed25519ctx", "BC"); // [USED]
        ctx.initSign(KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair().getPrivate()); // [USED]
        ph.update(LICENCE); // [USED]
        ctx.update(LICENCE); // [USED]
        return total + ph.sign().length + ctx.sign().length; // [USED]
    }

    // ---- key agreement --------------------------------------------------------
    static final Map<String, Integer> DH_GROUPS = Map.of(
            "modp1024", 1024, "modp1536", 1536, "modp2048", 2048, "modp3072", 3072, // [USED]
            "modp4096", 4096, "modp6144", 6144, "modp8192", 8192 // [USED]
    );
    static final List<String> RFC7919_GROUPS = List.of("ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"); // [UNUSED]
    static final int[] IKE_GROUP_IDS = {1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21}; // [UNUSED]

    static byte[] ecdh(String curve) throws Exception { // [USED]
        KeyPair a = ecKeyPair(curve); // [USED]
        KeyPair b = ecKeyPair(curve); // [USED]
        KeyAgreement ka = KeyAgreement.getInstance("ECDH", "BC"); // [USED]
        ka.init(a.getPrivate()); // [USED]
        ka.doPhase(b.getPublic(), true); // [USED]
        return ka.generateSecret(); // [USED]
    }

    static byte[] ecdhe() throws Exception { return ecdh("secp256r1"); } // [USED]

    static byte[] xdh(String curve) throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("XDH"); // [USED]
        kpg.initialize(curve.equals("X448") ? NamedParameterSpec.X448 : NamedParameterSpec.X25519); // [USED]
        KeyPair a = kpg.generateKeyPair(); // [USED]
        KeyPair b = kpg.generateKeyPair(); // [USED]
        KeyAgreement ka = KeyAgreement.getInstance(curve); // [USED]
        ka.init(a.getPrivate()); // [USED]
        ka.doPhase(b.getPublic(), true); // [USED]
        return ka.generateSecret(); // [USED]
    }

    static int ffdhEveryGroup() throws Exception { // [USED]
        int total = 0;
        for (int bits : DH_GROUPS.values()) { // [USED]
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH"); // [USED]
            kpg.initialize(bits); // [USED]
            KeyPair a = kpg.generateKeyPair(); // [USED]
            KeyPair b = kpg.generateKeyPair(); // [USED]
            KeyAgreement ka = KeyAgreement.getInstance("DH"); // [USED]
            ka.init(a.getPrivate()); // [USED]
            ka.doPhase(b.getPublic(), true); // [USED]
            total += ka.generateSecret().length; // [USED]
        }
        java.security.AlgorithmParameterGenerator apg = java.security.AlgorithmParameterGenerator.getInstance("DH"); // [USED]
        apg.init(new DHGenParameterSpec(2048, 256)); // [USED]
        DHParameterSpec spec = apg.generateParameters().getParameterSpec(DHParameterSpec.class); // [USED]
        return total + spec.getP().bitLength();
    }

    static BigInteger ecmqv() throws Exception { // [USED]
        KeyAgreement ka = KeyAgreement.getInstance("ECMQV", "BC"); // [USED]
        ECMQVBasicAgreement lightweight = new ECMQVBasicAgreement(); // [USED]
        return BigInteger.valueOf(ka.getAlgorithm().length() + lightweight.getFieldSize()); // [USED]
    }

    static byte[] ecies() throws Exception { // [USED]
        KeyPair kp = ecKeyPair("secp256r1"); // [USED]
        Cipher c = Cipher.getInstance("ECIESwithAES-CBC", "BC"); // [USED]
        c.init(Cipher.ENCRYPT_MODE, kp.getPublic(), new IESParameterSpec(null, null, 128, 128, new byte[16]), RNG); // [USED]
        IESEngine engineForm = null; // [USED]
        return c.doFinal(LICENCE); // [USED]
    }

    static int exoticSchemes() throws Exception { // [USED]
        ElGamalKeyPairGenerator eg = new ElGamalKeyPairGenerator(); // [USED]
        eg.init(new ElGamalKeyGenerationParameters(RNG, new ElGamalParameters(BigInteger.valueOf(23), BigInteger.valueOf(5)))); // [USED]
        AsymmetricCipherKeyPair kp = eg.generateKeyPair(); // [USED]
        ElGamalEngine engine = new ElGamalEngine(); // [USED]
        engine.init(true, kp.getPublic()); // [USED]
        Cipher elgamalJce = Cipher.getInstance("ElGamal/None/NoPadding", "BC"); // [USED]
        SRP6Client srp = new SRP6Client(); // [USED]
        srp.init(SRP6StandardGroups.rfc5054_2048, new SHA256Digest(), RNG); // [USED]
        int paillierKeyBits = 2048; // [UNUSED]
        String schnorr = "BIP340-Schnorr"; // [UNUSED]
        String pairing = "BLS12-381"; // [UNUSED]
        String ibe = "SM9"; // [UNUSED]
        DilithiumSigner notYet = null; // [UNUSED]
        return engine.getOutputBlockSize() + elgamalJce.getBlockSize() + paillierKeyBits + schnorr.length() + pairing.length() + ibe.length(); // [USED]
    }

    public static void main(String[] args) throws Exception {
        System.out.println(rsaEverySizeAndSignature() + rsaEncryptionPaddings() + rsaPssExplicit(rsaKeyPair(2048, E_F4)).length + rsaKem().length); // [USED]
        System.out.println(dsaAllSizes() + ecdsaEveryCurve() + sm2Sign().length + gostSign().length + eddsaFamily()); // [USED]
        System.out.println(ecdh("secp384r1").length + ecdhe().length + xdh("X25519").length + xdh("X448").length + ffdhEveryGroup()); // [USED]
        System.out.println(ecmqv() + " " + ecies().length + " " + exoticSchemes()); // [USED]
    }
}
