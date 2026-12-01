package com.acme.cryptoscan;

/*
 * Scenario s09 - post_quantum
 * PQC migration lab: KEMs and signatures through the JDK KEM API, the BouncyCastle provider (BC /
 * BCPQC parameter specs), BC lightweight generators and the liboqs Java wrapper. Broken schemes
 * stay in disabled code; hybrid names live in the TLS/SSH negotiation tables. [COMMENT]
 */

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.util.List;
import java.util.Map;

import javax.crypto.KEM;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec; // [USED]
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec; // [USED]
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec; // [USED]
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.bike.BIKEKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.bike.BIKEKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.bike.BIKEKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.bike.BIKEParameters; // [USED]
import org.bouncycastle.pqc.crypto.bike.BIKEPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.cmce.CMCEKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.cmce.CMCEKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.cmce.CMCEKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.cmce.CMCEParameters; // [USED]
import org.bouncycastle.pqc.crypto.cmce.CMCEPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.falcon.FalconParameters; // [USED]
import org.bouncycastle.pqc.crypto.falcon.FalconSigner; // [USED]
import org.bouncycastle.pqc.crypto.frodo.FrodoKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.frodo.FrodoKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.frodo.FrodoKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.frodo.FrodoParameters; // [USED]
import org.bouncycastle.pqc.crypto.frodo.FrodoPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.hqc.HQCKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.hqc.HQCKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.hqc.HQCParameters; // [USED]
import org.bouncycastle.pqc.crypto.hqc.HQCPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters; // [USED]
import org.bouncycastle.pqc.crypto.lms.LMSKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.lms.LMSKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.lms.LMSParameters; // [USED]
import org.bouncycastle.pqc.crypto.lms.LMSigParameters; // [USED]
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters; // [USED]
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters; // [USED]
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner; // [USED]
import org.bouncycastle.pqc.crypto.ntru.NTRUKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.ntru.NTRUKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.ntru.NTRUKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.ntru.NTRUParameters; // [USED]
import org.bouncycastle.pqc.crypto.ntru.NTRUPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeParameters; // [USED]
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.rainbow.RainbowSigner; // [DEAD]
import org.bouncycastle.pqc.crypto.saber.SABERKEMGenerator; // [USED]
import org.bouncycastle.pqc.crypto.saber.SABERKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.saber.SABERKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.saber.SABERParameters; // [USED]
import org.bouncycastle.pqc.crypto.saber.SABERPublicKeyParameters; // [USED]
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters; // [USED]
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner; // [USED]
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters; // [USED]
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator; // [USED]
import org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters; // [USED]
import org.bouncycastle.pqc.crypto.xmss.XMSSParameters; // [USED]
import org.bouncycastle.pqc.crypto.xmss.XMSSSigner; // [USED]
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec; // [USED]
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec; // [USED]
import org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec; // [USED]
import org.bouncycastle.pqc.jcajce.spec.XMSSMTParameterSpec; // [USED]
import org.bouncycastle.pqc.jcajce.spec.SIKEParameterSpec; // [DEAD]
import org.openquantumsafe.KeyEncapsulation;

public final class S09_PostQuantum {

    static {
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastlePQCProvider());
    }

    private static final SecureRandom RNG = new SecureRandom(); // [USED]
    private static final byte[] MSG = new byte[64];
    private static final boolean ENABLE_BROKEN_SCHEMES = false;

    /** Hybrid / composite names negotiated by the TLS and SSH stacks (consumed by S11). */ [COMMENT]
    static final List<String> HYBRID_GROUPS = List.of("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00", "p256_mlkem512", "x25519_mlkem768"); // [USED]
    static final List<String> SSH_PQ_KEX = List.of("mlkem768x25519-sha256", "sntrup761x25519-sha512"); // [USED]
    static final String COMPOSITE_SIG = "mldsa44_ed25519"; // [UNUSED]
    static final List<String> NOT_IN_BC = List.of("MAYO", "UOV", "SQIsign", "HAWK", "CROSS"); // [UNUSED]

    private S09_PostQuantum() {}

    // ---- JDK 24 KEM API --------------------------------------------------------
    static byte[] jdkMlKem() throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM"); // [USED]
        kpg.initialize(java.security.spec.NamedParameterSpec.ML_KEM_768); // [USED]
        KeyPair kp = kpg.generateKeyPair(); // [USED]
        KEM kem = KEM.getInstance("ML-KEM"); // [USED]
        KEM.Encapsulator enc = kem.newEncapsulator(kp.getPublic()); // [USED]
        KEM.Encapsulated res = enc.encapsulate(); // [USED]
        return res.encapsulation();
    }

    static byte[] jdkMlDsa() throws Exception { // [USED]
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-65"); // [USED]
        KeyPair kp = kpg.generateKeyPair(); // [USED]
        Signature s = Signature.getInstance("ML-DSA"); // [USED]
        s.initSign(kp.getPrivate()); // [USED]
        s.update(MSG); // [USED]
        return s.sign(); // [USED]
    }

    // ---- BC provider with parameter specs ---------------------------------------
    static final Map<String, Object> BC_KEM_SPECS = Map.of(
            "ML-KEM", MLKEMParameterSpec.ml_kem_768, // [USED]
            "Kyber", KyberParameterSpec.kyber1024, // [USED]
            "HQC", org.bouncycastle.pqc.jcajce.spec.HQCParameterSpec.hqc128, // [USED]
            "BIKE", org.bouncycastle.pqc.jcajce.spec.BIKEParameterSpec.bike128, // [USED]
            "CMCE", org.bouncycastle.pqc.jcajce.spec.CMCEParameterSpec.mceliece460896, // [USED]
            "Frodo", org.bouncycastle.pqc.jcajce.spec.FrodoParameterSpec.frodokem976shake, // [USED]
            "NTRU", org.bouncycastle.pqc.jcajce.spec.NTRUParameterSpec.ntruhrss701, // [USED]
            "SNTRUPrime", org.bouncycastle.pqc.jcajce.spec.SNTRUPrimeParameterSpec.sntrup761 // [USED]
    );

    static int bcProviderKems() throws Exception { // [USED]
        int total = 0;
        for (Map.Entry<String, Object> e : BC_KEM_SPECS.entrySet()) { // [USED]
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(e.getKey(), "BC"); // [USED]
            kpg.initialize((java.security.spec.AlgorithmParameterSpec) e.getValue(), RNG); // [USED]
            total += kpg.generateKeyPair().getPublic().getEncoded().length; // [USED]
        }
        return total;
    }

    static int bcProviderSignatures() throws Exception { // [USED]
        int total = 0;
        KeyPairGenerator ml = KeyPairGenerator.getInstance("ML-DSA", "BC"); // [USED]
        ml.initialize(MLDSAParameterSpec.ml_dsa_44, RNG); // [USED]
        total += sign("ML-DSA", ml.generateKeyPair()); // [USED]
        ml.initialize(MLDSAParameterSpec.ml_dsa_87, RNG); // [USED]
        total += sign("ML-DSA", ml.generateKeyPair()); // [USED]
        KeyPairGenerator slh = KeyPairGenerator.getInstance("SLH-DSA", "BC"); // [USED]
        for (var spec : new SLHDSAParameterSpec[]{SLHDSAParameterSpec.slh_dsa_sha2_128s, SLHDSAParameterSpec.slh_dsa_sha2_128f, SLHDSAParameterSpec.slh_dsa_sha2_192s, // [USED]
                SLHDSAParameterSpec.slh_dsa_sha2_192f, SLHDSAParameterSpec.slh_dsa_sha2_256s, SLHDSAParameterSpec.slh_dsa_sha2_256f, // [USED]
                SLHDSAParameterSpec.slh_dsa_shake_128s, SLHDSAParameterSpec.slh_dsa_shake_256f}) { // [USED]
            slh.initialize(spec, RNG); // [USED]
            total += sign("SLH-DSA", slh.generateKeyPair()); // [USED]
        }
        KeyPairGenerator dil = KeyPairGenerator.getInstance("Dilithium", "BCPQC"); // [USED]
        dil.initialize(DilithiumParameterSpec.dilithium3, RNG); // [USED]
        total += sign("Dilithium", dil.generateKeyPair()); // [USED]
        KeyPairGenerator falcon = KeyPairGenerator.getInstance("Falcon", "BCPQC"); // [USED]
        falcon.initialize(org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec.falcon_1024, RNG); // [USED]
        total += sign("Falcon", falcon.generateKeyPair()); // [USED]
        KeyPairGenerator sphincs = KeyPairGenerator.getInstance("SPHINCSPlus", "BCPQC"); // [USED]
        sphincs.initialize(SPHINCSPlusParameterSpec.sha2_128s, RNG); // [USED]
        total += sign("SPHINCSPlus", sphincs.generateKeyPair()); // [USED]
        KeyPairGenerator xmssmt = KeyPairGenerator.getInstance("XMSSMT", "BCPQC"); // [USED]
        xmssmt.initialize(XMSSMTParameterSpec.XMSSMT_SHA2_20d2_256, RNG); // [USED]
        total += sign("XMSSMT", xmssmt.generateKeyPair()); // [USED]
        return total;
    }

    private static int sign(String alg, KeyPair kp) throws Exception {
        Signature s = Signature.getInstance(alg, "BC"); // [USED]
        s.initSign(kp.getPrivate()); // [USED]
        s.update(MSG); // [USED]
        return s.sign().length; // [USED]
    }

    // ---- BC lightweight ------------------------------------------------------
    static int lightweightKems() { // [USED]
        int total = 0;
        MLKEMKeyPairGenerator mlkem = new MLKEMKeyPairGenerator(); // [USED]
        for (MLKEMParameters p : new MLKEMParameters[]{MLKEMParameters.ml_kem_512, MLKEMParameters.ml_kem_768, MLKEMParameters.ml_kem_1024}) { // [USED]
            mlkem.init(new MLKEMKeyGenerationParameters(RNG, p)); // [USED]
            AsymmetricCipherKeyPair kp = mlkem.generateKeyPair(); // [USED]
            SecretWithEncapsulation enc = new MLKEMGenerator(RNG).generateEncapsulated((MLKEMPublicKeyParameters) kp.getPublic()); // [USED]
            total += enc.getSecret().length;
        }
        HQCKeyPairGenerator hqc = new HQCKeyPairGenerator(); // [USED]
        hqc.init(new HQCKeyGenerationParameters(RNG, HQCParameters.hqc192)); // [USED]
        total += new HQCKEMGenerator(RNG).generateEncapsulated((HQCPublicKeyParameters) hqc.generateKeyPair().getPublic()).getSecret().length; // [USED]
        BIKEKeyPairGenerator bike = new BIKEKeyPairGenerator(); // [USED]
        bike.init(new BIKEKeyGenerationParameters(RNG, BIKEParameters.bike192)); // [USED]
        total += new BIKEKEMGenerator(RNG).generateEncapsulated((BIKEPublicKeyParameters) bike.generateKeyPair().getPublic()).getSecret().length; // [USED]
        CMCEKeyPairGenerator cmce = new CMCEKeyPairGenerator(); // [USED]
        cmce.init(new CMCEKeyGenerationParameters(RNG, CMCEParameters.mceliece348864r3)); // [USED]
        total += new CMCEKEMGenerator(RNG).generateEncapsulated((CMCEPublicKeyParameters) cmce.generateKeyPair().getPublic()).getSecret().length; // [USED]
        FrodoKeyPairGenerator frodo = new FrodoKeyPairGenerator(); // [USED]
        frodo.init(new FrodoKeyGenerationParameters(RNG, FrodoParameters.frodokem640aes)); // [USED]
        total += new FrodoKEMGenerator(RNG).generateEncapsulated((FrodoPublicKeyParameters) frodo.generateKeyPair().getPublic()).getSecret().length; // [USED]
        NTRUKeyPairGenerator ntru = new NTRUKeyPairGenerator(); // [USED]
        ntru.init(new NTRUKeyGenerationParameters(RNG, NTRUParameters.ntruhps2048509)); // [USED]
        total += new NTRUKEMGenerator(RNG).generateEncapsulated((NTRUPublicKeyParameters) ntru.generateKeyPair().getPublic()).getSecret().length; // [USED]
        SNTRUPrimeKeyPairGenerator sntrup = new SNTRUPrimeKeyPairGenerator(); // [USED]
        sntrup.init(new SNTRUPrimeKeyGenerationParameters(RNG, SNTRUPrimeParameters.sntrup761)); // [USED]
        total += new SNTRUPrimeKEMGenerator(RNG).generateEncapsulated((SNTRUPrimePublicKeyParameters) sntrup.generateKeyPair().getPublic()).getSecret().length; // [USED]
        SABERKeyPairGenerator saber = new SABERKeyPairGenerator(); // [USED]
        saber.init(new SABERKeyGenerationParameters(RNG, SABERParameters.saberkem256r3)); // [USED]
        total += new SABERKEMGenerator(RNG).generateEncapsulated((SABERPublicKeyParameters) saber.generateKeyPair().getPublic()).getSecret().length; // [USED]
        return total;
    }

    static int lightweightSignatures() throws Exception { // [USED]
        int total = 0;
        MLDSAKeyPairGenerator mldsa = new MLDSAKeyPairGenerator(); // [USED]
        mldsa.init(new MLDSAKeyGenerationParameters(RNG, MLDSAParameters.ml_dsa_65)); // [USED]
        MLDSASigner ms = new MLDSASigner(); // [USED]
        ms.init(true, mldsa.generateKeyPair().getPrivate()); // [USED]
        total += ms.generateSignature(MSG).length; // [USED]
        SLHDSAKeyPairGenerator slh = new SLHDSAKeyPairGenerator(); // [USED]
        slh.init(new SLHDSAKeyGenerationParameters(RNG, SLHDSAParameters.slh_dsa_shake_192s)); // [USED]
        SLHDSASigner ss = new SLHDSASigner(); // [USED]
        ss.init(true, slh.generateKeyPair().getPrivate()); // [USED]
        total += ss.generateSignature(MSG).length; // [USED]
        FalconKeyPairGenerator falcon = new FalconKeyPairGenerator(); // [USED]
        falcon.init(new FalconKeyGenerationParameters(RNG, FalconParameters.falcon_512)); // [USED]
        FalconSigner fs = new FalconSigner(); // [USED]
        fs.init(true, falcon.generateKeyPair().getPrivate()); // [USED]
        total += fs.generateSignature(MSG).length; // [USED]
        XMSSKeyPairGenerator xmss = new XMSSKeyPairGenerator(); // [USED]
        xmss.init(new XMSSKeyGenerationParameters(new XMSSParameters(10, new org.bouncycastle.crypto.digests.SHA256Digest()), RNG)); // [USED]
        XMSSSigner xs = new XMSSSigner(); // [USED]
        xs.init(true, xmss.generateKeyPair().getPrivate()); // [USED]
        XMSSMTParameters mt = new XMSSMTParameters(20, 2, new org.bouncycastle.crypto.digests.SHA512Digest()); // [USED]
        LMSKeyPairGenerator lms = new LMSKeyPairGenerator(); // [USED]
        lms.init(new LMSKeyGenerationParameters(new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4), RNG)); // [USED]
        total += lms.generateKeyPair().getPublic().toString().length() + mt.getHeight(); // [USED]
        return total;
    }

    // ---- liboqs ----------------------------------------------------------------
    static byte[] liboqs() { // [USED]
        KeyEncapsulation kem = new KeyEncapsulation("ML-KEM-768"); // [USED]
        byte[] pub = kem.generate_keypair(); // [USED]
        org.openquantumsafe.Signature sig = new org.openquantumsafe.Signature("ML-DSA-65"); // [USED]
        sig.generate_keypair(); // [USED]
        byte[] signed = sig.sign(MSG); // [USED]
        KeyEncapsulation hqc = new KeyEncapsulation("HQC-256"); // [USED]
        KeyEncapsulation mceliece = new KeyEncapsulation("Classic-McEliece-6688128"); // [USED]
        org.openquantumsafe.Signature falcon = new org.openquantumsafe.Signature("Falcon-1024"); // [USED]
        org.openquantumsafe.Signature sphincs = new org.openquantumsafe.Signature("SPHINCS+-SHAKE-256f-simple"); // [USED]
        org.openquantumsafe.Signature mayo = new org.openquantumsafe.Signature("MAYO-1"); // [USED]
        return kem.encap_secret(pub)[0]; // [USED]
    }

    // ---- broken schemes: never reachable ------------------------------------------
    static void brokenSchemes() throws Exception { // [DEAD]
        if (ENABLE_BROKEN_SCHEMES) {
            KeyPairGenerator sike = KeyPairGenerator.getInstance("SIKE", "BCPQC"); // [DEAD]
            sike.initialize(SIKEParameterSpec.sikep434, RNG); // [DEAD]
            RainbowSigner rainbow = new RainbowSigner(); // [DEAD]
            KeyPairGenerator rb = KeyPairGenerator.getInstance("Rainbow", "BCPQC"); // [DEAD]
            rb.initialize(org.bouncycastle.pqc.jcajce.spec.RainbowParameterSpec.rainbowIIIclassic, RNG); // [DEAD]
        }
        // SIDH / SIKE were broken by the Castryck-Decru attack in 2022; Rainbow by Beullens. [COMMENT]
    }

    public static void main(String[] args) throws Exception {
        System.out.println(jdkMlKem().length + jdkMlDsa().length + bcProviderKems() + bcProviderSignatures()); // [USED]
        System.out.println(lightweightKems() + lightweightSignatures() + liboqs().length); // [USED]
        System.out.println(HYBRID_GROUPS.size() + SSH_PQ_KEX.size()); // [USED]
    }
}
