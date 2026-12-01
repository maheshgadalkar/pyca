package com.acme.cryptoscan;

/*
 * Scenario s12 - certs_keys_keystores
 * Internal PKI tooling: key-pair generation with sizes/curves in variables, CSRs, self-signed X.509 [COMMENT]
 * with a signature-algorithm variable, OIDs, PEM/DER, encrypted PKCS#8, PKCS#12 and every keystore [COMMENT]
 * type, PKCS#11 mechanism configuration, key wrapping, certificate fingerprints, CRL and OCSP. [COMMENT]
 */

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec; // [USED]
import java.util.Date;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers; // [USED]
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers; // [USED]
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers; // [USED]
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers; // [USED]
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.CertificateID; // [USED]
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.openssl.PKCS8Generator; // [USED]
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class S12_CertsKeysKeystores {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // ---- key parameters in variables ------------------------------------------------ // [COMMENT]
    static final int RSA_BITS = 3072; // [USED]
    static final int RSA_LEGACY_BITS = 1024; // [UNUSED]
    static final String EC_CURVE = "secp384r1"; // [USED]
    static final String ED_ALG = "Ed25519"; // [USED]
    static final String PQ_SIG_ALG = "ML-DSA-44"; // [USED]

    // ---- signature algorithm names and OIDs -----------------------------------------------
    static final String SIG_ALG_RSA = "SHA256withRSA"; // [USED]
    static final String SIG_ALG_EC = "SHA384withECDSA"; // [USED]
    static final String SIG_ALG_RSA_PSS = "SHA256withRSAandMGF1"; // [USED]
    static final String SIG_ALG_LEGACY_SHA1 = "SHA1withRSA"; // [USED]
    static final String SIG_ALG_LEGACY_MD5 = "MD5withRSA"; // [UNUSED]
    static final Map<String, String> X509_SIG_NAMES = Map.of( // [USED]
            "rsa", "sha256WithRSAEncryption", "ec", "ecdsa-with-SHA256", "sha1", "sha1WithRSAEncryption", // [USED]
            "md5", "md5WithRSAEncryption", "ed", "Ed25519", "pq", "id-ML-DSA-44" // [USED]
    );
    static final Map<String, String> OIDS = Map.of(
            "sha256WithRSAEncryption", "1.2.840.113549.1.1.11", // [USED]
            "ecdsa-with-SHA256", "1.2.840.10045.4.3.2", // [USED]
            "id-sha256", "2.16.840.1.101.3.4.2.1", // [USED]
            "id-Ed25519", "1.3.101.112", // [USED]
            "id-ML-DSA-44", "2.16.840.1.101.3.4.3.17", // [USED]
            "id-aes256-GCM", "2.16.840.1.101.3.4.1.46" // [UNUSED]
    );

    static final List<String> KEYSTORE_TYPES = List.of("JKS", "JCEKS", "PKCS12", "BKS", "BCFKS", "UBER"); // [USED]
    static final String PKCS11_CONFIG = "name=softhsm\nlibrary=/usr/lib/softhsm/libsofthsm2.so\n" // [USED]
            + "enabledMechanisms = { CKM_AES_GCM CKM_SHA256_RSA_PKCS CKM_ECDSA CKM_RSA_PKCS_OAEP CKM_SHA256 }\n" // [USED]
            + "disabledMechanisms = { CKM_DES_CBC CKM_RC4 CKM_MD5 CKM_SHA1_RSA_PKCS }\n"; // [USED]

    private S12_CertsKeysKeystores() {}

    // ---- key pairs ------------------------------------------------------------------------------
    static KeyPair generate(String kind) throws Exception { // [USED]
        KeyPairGenerator kpg;
        switch (kind) {
            case "rsa" -> {
                kpg = KeyPairGenerator.getInstance("RSA"); // [USED]
                kpg.initialize(RSA_BITS); // [USED]
            }
            case "ec" -> {
                kpg = KeyPairGenerator.getInstance("EC"); // [USED]
                kpg.initialize(new ECGenParameterSpec(EC_CURVE)); // [USED]
            }
            case "ed" -> kpg = KeyPairGenerator.getInstance(ED_ALG); // [USED]
            case "pq" -> kpg = KeyPairGenerator.getInstance(PQ_SIG_ALG, "BC"); // [USED]
            default -> throw new IllegalArgumentException(kind);
        }
        return kpg.generateKeyPair(); // [USED]
    }

    // ---- CSR + self-signed certificate -------------------------------------------------------
    static PKCS10CertificationRequest csr(KeyPair kp, String sigAlg) throws Exception { // [USED]
        X500Principal subject = new X500Principal("CN=api.acme.internal, O=ACME");
        ContentSigner signer = new JcaContentSignerBuilder(sigAlg).setProvider("BC").build(kp.getPrivate()); // [USED]
        return new JcaPKCS10CertificationRequestBuilder(subject, kp.getPublic()).build(signer); // [USED]
    }

    static X509Certificate selfSigned(KeyPair kp, String signatureAlgorithm) throws Exception { // [USED]
        X500Principal dn = new X500Principal("CN=ACME Internal Root CA");
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + 365L * 24 * 3600 * 1000);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(dn, BigInteger.ONE, notBefore, notAfter, dn, kp.getPublic()); // [USED]
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm).build(kp.getPrivate()); // [USED]
        X509CertificateHolder holder = builder.build(signer); // [USED]
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(holder); // [USED]
    }

    static List<X509Certificate> issueAllFlavours() throws Exception { // [USED]
        return List.of(
                selfSigned(generate("rsa"), SIG_ALG_RSA), // [USED]
                selfSigned(generate("rsa"), SIG_ALG_RSA_PSS), // [USED]
                selfSigned(generate("rsa"), SIG_ALG_LEGACY_SHA1), // [USED]
                selfSigned(generate("ec"), SIG_ALG_EC), // [USED]
                selfSigned(generate("ed"), X509_SIG_NAMES.get("ed")), // [USED]
                selfSigned(generate("pq"), PQ_SIG_ALG) // [USED]
        );
    }

    static String describeSignature(X509Certificate cert) { // [USED]
        ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(cert.getSigAlgOID()); // [USED]
        String friendly = new DefaultAlgorithmNameFinder().getAlgorithmName(oid); // [USED]
        boolean sha256Rsa = oid.equals(PKCSObjectIdentifiers.sha256WithRSAEncryption); // [USED]
        boolean ecdsaSha256 = oid.equals(X9ObjectIdentifiers.ecdsa_with_SHA256); // [USED]
        boolean ed25519 = oid.equals(EdECObjectIdentifiers.id_Ed25519); // [USED]
        boolean mldsa = oid.equals(NISTObjectIdentifiers.id_ml_dsa_44); // [USED]
        boolean knownById = oid.getId().equals(OIDS.get("sha256WithRSAEncryption")); // [USED]
        return friendly + " " + cert.getSigAlgName() + sha256Rsa + ecdsaSha256 + ed25519 + mldsa + knownById; // [USED]
    }

    // ---- PEM / DER / PKCS#8 ------------------------------------------------------------------------ // [COMMENT]
    static String pemEncryptedPkcs8(PrivateKey key, char[] password) throws Exception { // [USED]
        var encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.AES_256_CBC) // [USED]
                .setPRF(PKCS8Generator.PRF_HMACSHA256) // [USED]
                .setIterationCount(100_000)
                .setPassword(password)
                .setProvider("BC")
                .build();
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(sw)) {
            pw.writeObject(new JcaPKCS8Generator(key, encryptor)); // [USED]
        }
        return sw.toString();
    }

    static String pemLegacyEncrypted(PrivateKey key, char[] password) throws Exception { // [USED]
        var legacy = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.PBE_SHA1_3DES).setPassword(password).build(); // [USED]
        var openssl = new JcePEMEncryptorBuilder("DES-EDE3-CBC").build(password); // [USED]
        ASN1ObjectIdentifier md5des = PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC; // [UNUSED]
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pw = new JcaPEMWriter(sw)) {
            pw.writeObject(new JcaPKCS8Generator(key, legacy)); // [USED]
            pw.writeObject(key, openssl); // [USED]
        }
        return sw.toString();
    }

    static byte[] jdkPbes2(byte[] der, char[] password) throws Exception { // [USED]
        String pbe = "PBEWithHmacSHA256AndAES_256"; // [USED]
        SecretKey k = SecretKeyFactory.getInstance(pbe).generateSecret(new PBEKeySpec(password)); // [USED]
        Cipher c = Cipher.getInstance(pbe); // [USED]
        c.init(Cipher.ENCRYPT_MODE, k); // [USED]
        return c.doFinal(der); // [USED]
    }

    // ---- keystores ------------------------------------------------------------------------------------
    static KeyStore openStore(String type, char[] password) throws Exception { // [USED]
        KeyStore ks = type.startsWith("B") || type.equals("UBER") ? KeyStore.getInstance(type, "BC") : KeyStore.getInstance(type); // [USED]
        ks.load(null, password); // [USED]
        return ks;
    }

    static int everyKeystoreType(KeyPair kp, X509Certificate cert, char[] pw) throws Exception { // [USED]
        Security.setProperty("keystore.pkcs12.keyProtectionAlgorithm", "PBEWithHmacSHA256AndAES_256"); // [USED]
        Security.setProperty("keystore.pkcs12.certProtectionAlgorithm", "PBEWithSHA1AndRC2_40"); // [USED]
        Security.setProperty("keystore.pkcs12.macAlgorithm", "HmacPBESHA256"); // [USED]
        int n = 0;
        for (String type : KEYSTORE_TYPES) { // [USED]
            KeyStore ks = openStore(type, pw); // [USED]
            ks.setKeyEntry("tls", kp.getPrivate(), pw, new X509Certificate[]{cert}); // [USED]
            n += ks.size();
        }
        KeyStore hsm = KeyStore.getInstance("PKCS11", Security.getProvider("SunPKCS11").configure(PKCS11_CONFIG)); // [USED]
        hsm.load(null, pw); // [USED]
        return n + hsm.size();
    }

    // ---- key wrap ------------------------------------------------------------------------------------- // [COMMENT]
    static byte[] wrapDataKey(SecretKey kek, SecretKey dek, java.security.PublicKey rsaPub) throws Exception { // [USED]
        Cipher aesKw = Cipher.getInstance("AESWrap"); // [USED]
        aesKw.init(Cipher.WRAP_MODE, kek); // [USED]
        Cipher rsaOaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // [USED]
        rsaOaep.init(Cipher.WRAP_MODE, rsaPub); // [USED]
        byte[] a = aesKw.wrap(dek); // [USED]
        byte[] b = rsaOaep.wrap(dek); // [USED]
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ---- fingerprints, CRL, OCSP ------------------------------------------------------------------------
    static Map<String, byte[]> fingerprints(X509Certificate cert) throws Exception { // [USED]
        byte[] der = cert.getEncoded();
        return Map.of(
                "sha256", MessageDigest.getInstance("SHA-256").digest(der), // [USED]
                "sha1", MessageDigest.getInstance("SHA-1").digest(der), // [USED]
                "md5", MessageDigest.getInstance("MD5").digest(der) // [USED]
        );
    }

    static X509CRLHolder crl(KeyPair ca, X509Certificate revoked) throws Exception { // [USED]
        X509v2CRLBuilder builder = new X509v2CRLBuilder(new org.bouncycastle.asn1.x500.X500Name("CN=ACME Internal Root CA"), new Date()); // [USED]
        builder.addCRLEntry(revoked.getSerialNumber(), new Date(), 1);
        return builder.build(new JcaContentSignerBuilder("SHA384withECDSA").build(ca.getPrivate())); // [USED]
    }

    static byte[] ocspRequest(X509Certificate issuer, X509Certificate subject) throws Exception { // [USED]
        var digestProvider = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID id = new CertificateID(digestProvider.get(CertificateID.HASH_SHA1), new X509CertificateHolder(issuer.getEncoded()), subject.getSerialNumber()); // [USED]
        return new OCSPReqBuilder().addRequest(id).build().getEncoded(); // [USED]
    }

    public static void main(String[] args) throws Exception {
        char[] pw = "changeit".toCharArray();
        List<X509Certificate> certs = issueAllFlavours(); // [USED]
        for (X509Certificate c : certs) System.out.println(describeSignature(c)); // [USED]
        KeyPair rsa = generate("rsa"); // [USED]
        System.out.println(csr(rsa, SIG_ALG_RSA).getSignatureAlgorithm() + pemEncryptedPkcs8(rsa.getPrivate(), pw).length()); // [USED]
        System.out.println(pemLegacyEncrypted(rsa.getPrivate(), pw).length() + jdkPbes2(rsa.getPrivate().getEncoded(), pw).length); // [USED]
        System.out.println(everyKeystoreType(rsa, certs.get(0), pw)); // [USED]
        SecretKey kek = new SecretKeySpec(new byte[32], "AES"); // [USED]
        SecretKey dek = new SecretKeySpec(new byte[16], "AES"); // [USED]
        System.out.println(wrapDataKey(kek, dek, rsa.getPublic()).length + fingerprints(certs.get(0)).size()); // [USED]
        KeyPair ca = generate("ec"); // [USED]
        System.out.println(crl(ca, certs.get(1)).getEncoded().length + ocspRequest(certs.get(0), certs.get(1)).length); // [USED]
        System.out.println(CertificateFactory.getInstance("X.509").getType()); // [USED]
    }
}
