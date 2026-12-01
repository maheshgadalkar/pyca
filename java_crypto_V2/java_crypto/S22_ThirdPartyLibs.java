package com.acme.cryptoscan;

/*
 * Scenario s22 - third_party_libs
 * One representative snippet per popular JVM crypto library: Tink, Spring Security, Commons Codec,
 * Guava, jBCrypt, argon2-jvm, Password4j, Jasypt, Shiro, Web3j, BitcoinJ, Keyczar, Conscrypt,
 * wolfJCE, BC-FIPS, Android Keystore, Nimbus JOSE, jjwt. Imports that are present but unused are
 * tagged on the import line.
 */

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec; // [USED]

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import org.apache.commons.codec.digest.Blake3; // [USED]
import org.apache.commons.codec.digest.DigestUtils; // [USED]
import org.apache.commons.codec.digest.HmacUtils; // [UNUSED]
import org.apache.commons.codec.digest.MessageDigestAlgorithms; // [USED]
import org.apache.commons.codec.digest.MurmurHash3; // [FP]
import org.apache.shiro.crypto.AesCipherService; // [USED]
import org.apache.shiro.crypto.hash.Md5Hash; // [USED]
import org.apache.shiro.crypto.hash.Sha256Hash; // [USED]
import org.apache.shiro.crypto.hash.SimpleHash; // [USED]
import org.bitcoinj.core.Sha256Hash; // [USED]
import org.bitcoinj.crypto.HDKeyDerivation; // [USED]
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider; // [USED]
import org.conscrypt.Conscrypt;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor; // [USED]
import org.jasypt.util.password.StrongPasswordEncryptor; // [USED]
import org.jasypt.util.text.AES256TextEncryptor; // [USED]
import org.keyczar.Crypter; // [UNUSED]
import org.keyczar.DefaultKeyType; // [UNUSED]
import org.mindrot.jbcrypt.BCrypt; // [USED]
import org.springframework.security.crypto.encrypt.Encryptors; // [USED]
import org.springframework.security.crypto.factory.PasswordEncoderFactories; // [USED]
import org.springframework.security.crypto.keygen.KeyGenerators;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder; // [USED]
import org.springframework.security.crypto.password.LdapShaPasswordEncoder; // [USED]
import org.springframework.security.crypto.password.MessageDigestPasswordEncoder; // [USED]
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder; // [USED]
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder; // [UNUSED]
import org.web3j.crypto.ECKeyPair; // [USED]
import org.web3j.crypto.Hash; // [USED]
import org.web3j.crypto.Keys; // [USED]
import org.web3j.crypto.Sign; // [USED]
import org.web3j.crypto.Wallet; // [USED]

import com.google.common.hash.Hashing; // [USED]
import com.google.crypto.tink.Aead; // [USED]
import com.google.crypto.tink.DeterministicAead; // [USED]
import com.google.crypto.tink.KeyTemplates; // [USED]
import com.google.crypto.tink.KeysetHandle; // [USED]
import com.google.crypto.tink.Mac; // [USED]
import com.google.crypto.tink.PublicKeySign; // [USED]
import com.google.crypto.tink.aead.AeadConfig; // [USED]
import com.google.crypto.tink.aead.AeadKeyTemplates; // [USED]
import com.google.crypto.tink.daead.DeterministicAeadConfig; // [USED]
import com.google.crypto.tink.hybrid.HybridKeyTemplates; // [UNUSED]
import com.google.crypto.tink.mac.MacConfig; // [USED]
import com.google.crypto.tink.signature.SignatureConfig; // [USED]
import com.google.crypto.tink.signature.SignatureKeyTemplates; // [USED]
import com.google.crypto.tink.streamingaead.StreamingAeadKeyTemplates; // [UNUSED]
import com.nimbusds.jose.JWSAlgorithm; // [USED]
import com.nimbusds.jose.JWSHeader; // [USED]
import com.nimbusds.jose.crypto.MACSigner; // [USED]
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT; // [USED]
import com.password4j.Password; // [USED]
import com.wolfssl.provider.jce.WolfCryptProvider; // [USED]

import android.security.keystore.KeyGenParameterSpec; // [USED]
import android.security.keystore.KeyProperties; // [USED]
import de.mkammerer.argon2.Argon2Factory; // [USED]
import io.jsonwebtoken.Jwts; // [USED]
import io.jsonwebtoken.security.Keys; // [USED]

public final class S22_ThirdPartyLibs {

    private static final byte[] DATA = "third-party".getBytes(StandardCharsets.UTF_8);

    private S22_ThirdPartyLibs() {}

    // ---- Google Tink -----------------------------------------------------------------------------------------
    static int tink() throws Exception {
        AeadConfig.register(); // [USED]
        MacConfig.register(); // [USED]
        SignatureConfig.register(); // [USED]
        DeterministicAeadConfig.register(); // [USED]
        KeysetHandle aeadHandle = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM")); // [USED]
        Aead aead = aeadHandle.getPrimitive(Aead.class); // [USED]
        byte[] ct = aead.encrypt(DATA, new byte[0]); // [USED]
        KeysetHandle ctrHmac = KeysetHandle.generateNew(AeadKeyTemplates.AES128_CTR_HMAC_SHA256); // [USED]
        KeysetHandle chacha = KeysetHandle.generateNew(KeyTemplates.get("XCHACHA20_POLY1305")); // [USED]
        KeysetHandle eax = KeysetHandle.generateNew(KeyTemplates.get("AES128_EAX")); // [USED]
        KeysetHandle gcmSiv = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM_SIV")); // [USED]
        KeysetHandle macHandle = KeysetHandle.generateNew(KeyTemplates.get("HMAC_SHA256")); // [USED]
        Mac mac = macHandle.getPrimitive(Mac.class); // [USED]
        byte[] tag = mac.computeMac(DATA); // [USED]
        KeysetHandle sigHandle = KeysetHandle.generateNew(SignatureKeyTemplates.ECDSA_P256); // [USED]
        PublicKeySign signer = sigHandle.getPrimitive(PublicKeySign.class); // [USED]
        byte[] sig = signer.sign(DATA); // [USED]
        KeysetHandle ed = KeysetHandle.generateNew(KeyTemplates.get("ED25519")); // [USED]
        KeysetHandle daead = KeysetHandle.generateNew(KeyTemplates.get("AES256_SIV")); // [USED]
        DeterministicAead det = daead.getPrimitive(DeterministicAead.class); // [USED]
        byte[] detCt = det.encryptDeterministically(DATA, new byte[0]); // [USED]
        KeysetHandle unusedTemplate = KeysetHandle.generateNew(KeyTemplates.get("AES128_GCM")); // [UNUSED]
        return ct.length + tag.length + sig.length + detCt.length + ctrHmac.size() + chacha.size() + eax.size() + gcmSiv.size() + ed.size();
    }

    // ---- Spring Security --------------------------------------------------------------------------------------
    static int springSecurity() {
        DelegatingPasswordEncoder delegating = (DelegatingPasswordEncoder) PasswordEncoderFactories.createDelegatingPasswordEncoder(); // [USED]
        String encoded = delegating.encode("pw"); // [USED]
        String md5 = new MessageDigestPasswordEncoder("MD5").encode("pw"); // [USED]
        String ldap = new LdapShaPasswordEncoder().encode("pw"); // [USED]
        String pbkdf2 = new Pbkdf2PasswordEncoder("pepper", 16, 310_000, Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256).encode("pw"); // [USED]
        String salt = KeyGenerators.string().generateKey();
        String aesGcm = Encryptors.stronger("pw", salt).encrypt(DATA).length + ""; // [USED]
        String aesCbc = Encryptors.text("pw", salt).encrypt("x"); // [USED]
        return encoded.length() + md5.length() + ldap.length() + pbkdf2.length() + aesGcm.length() + aesCbc.length();
    }

    // ---- Commons Codec / Guava ---------------------------------------------------------------------------------
    static String commonsAndGuava() {
        String a = DigestUtils.sha3_512Hex(DATA); // [USED]
        String b = new DigestUtils(MessageDigestAlgorithms.SHA_512_256).digestAsHex(DATA); // [USED]
        String c = DigestUtils.sha1Hex(DATA); // [USED]
        Blake3 keyed = Blake3.initKeyedHash(new byte[32]); // [USED]
        keyed.update(DATA); // [USED]
        byte[] blake = keyed.doFinalize(32); // [USED]
        long murmur = MurmurHash3.hash32x86(DATA); // [FP]
        String guavaSha = Hashing.sha512().hashBytes(DATA).toString(); // [USED]
        long guavaCrc = Hashing.crc32c().hashBytes(DATA).padToLong(); // [FP]
        long guavaSip = Hashing.sipHash24().hashBytes(DATA).asLong(); // [USED]
        return a + b + c + blake.length + murmur + guavaSha + guavaCrc + guavaSip;
    }

    // ---- password libraries ----------------------------------------------------------------------------------
    static String passwordLibs() {
        String jb = BCrypt.hashpw("pw", BCrypt.gensalt(12)); // [USED]
        boolean jbOk = BCrypt.checkpw("pw", jb); // [USED]
        String argon = Argon2Factory.create(Argon2Factory.Argon2Types.ARGON2i).hash(2, 65536, 1, "pw".toCharArray()); // [USED]
        String p4jScrypt = Password.hash("pw").addRandomSalt().withScrypt().getResult(); // [USED]
        String p4jArgon = Password.hash("pw").addRandomSalt().withArgon2().getResult(); // [USED]
        String p4jBcrypt = Password.hash("pw").withBcrypt().getResult(); // [USED]
        return jb + jbOk + argon + p4jScrypt + p4jArgon + p4jBcrypt;
    }

    // ---- Jasypt / Shiro ----------------------------------------------------------------------------------------
    static String jasyptAndShiro() {
        StandardPBEStringEncryptor pbe = new StandardPBEStringEncryptor(); // [USED]
        pbe.setAlgorithm("PBEWithMD5AndDES"); // [USED]
        pbe.setPassword("pw");
        String weak = pbe.encrypt("secret"); // [USED]
        StandardPBEStringEncryptor strong = new StandardPBEStringEncryptor(); // [USED]
        strong.setAlgorithm("PBEWITHHMACSHA512ANDAES_256"); // [USED]
        strong.setPassword("pw");
        strong.setIvGenerator(new org.jasypt.iv.RandomIvGenerator());
        String aes = new AES256TextEncryptor().encrypt("secret"); // [USED]
        String pwHash = new StrongPasswordEncryptor().encryptPassword("pw"); // [USED]
        String shiroSha = new Sha256Hash("pw", "salt", 1024).toHex(); // [USED]
        String shiroMd5 = new Md5Hash("pw").toHex(); // [USED]
        String shiroSimple = new SimpleHash("SHA-512", "pw", "salt", 500_000).toBase64(); // [USED]
        AesCipherService shiroAes = new AesCipherService(); // [USED]
        shiroAes.setKeySize(256); // [USED]
        return weak + strong.encrypt("secret") + aes + pwHash + shiroSha + shiroMd5 + shiroSimple + shiroAes.getAlgorithmName(); // [USED]
    }

    // ---- Web3j / BitcoinJ --------------------------------------------------------------------------------------
    static String blockchain() throws Exception {
        ECKeyPair pair = Keys.createEcKeyPair(); // [USED]
        byte[] keccak = Hash.sha3(DATA); // [USED]
        Sign.SignatureData sig = Sign.signMessage(DATA, pair); // [USED]
        String address = Keys.getAddress(pair); // [USED]
        var wallet = Wallet.createStandard("pw", pair); // [USED]
        byte[] twice = Sha256Hash.hashTwice(DATA); // [USED]
        byte[] hash160 = org.bitcoinj.core.Utils.sha256hash160(DATA); // [USED]
        var master = HDKeyDerivation.createMasterPrivateKey(new byte[32]); // [USED]
        return keccak.length + address + sig.getV().length + wallet.getCrypto().getCipher() + twice.length + hash160.length + master.getPathAsString(); // [USED]
    }

    // ---- providers: Conscrypt, wolfJCE, BC-FIPS -----------------------------------------------------------------------
    static int providers() throws Exception {
        Security.insertProviderAt(Conscrypt.newProvider(), 1); // [USED]
        Security.addProvider(new WolfCryptProvider()); // [USED]
        Security.addProvider(new BouncyCastleFipsProvider()); // [USED]
        javax.net.ssl.SSLContext tls = javax.net.ssl.SSLContext.getInstance("TLSv1.3", "Conscrypt"); // [USED]
        java.security.MessageDigest wolf = java.security.MessageDigest.getInstance("SHA-256", "wolfJCE"); // [USED]
        javax.crypto.Cipher fips = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding", "BCFIPS"); // [USED]
        return tls.getProtocol().length() + wolf.digest(DATA).length + fips.getBlockSize(); // [USED]
    }

    // ---- Android Keystore -------------------------------------------------------------------------------------------------
    static SecretKey androidKeystore() throws Exception {
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder("pii", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM) // [USED]
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE) // [USED]
                .setKeySize(256) // [USED]
                .setIsStrongBoxBacked(true)
                .build();
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"); // [USED]
        kg.init(spec); // [USED]
        KeyGenParameterSpec signSpec = new KeyGenParameterSpec.Builder("sign", KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")) // [USED]
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512) // [USED]
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS) // [USED]
                .build();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"); // [USED]
        kpg.initialize(signSpec); // [USED]
        String legacy = KeyProperties.KEY_ALGORITHM_3DES; // [UNUSED]
        return kg.generateKey(); // [USED]
    }

    // ---- JOSE libraries -----------------------------------------------------------------------------------------------------
    static String jose() throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().subject("alice").build()); // [USED]
        jwt.sign(new MACSigner(new byte[32])); // [USED]
        String nimbus = jwt.serialize();
        String jjwt = Jwts.builder().subject("alice").signWith(Keys.hmacShaKeyFor(new byte[64]), Jwts.SIG.HS512).compact(); // [USED]
        return nimbus + jjwt;
    }

    public static void main(String[] args) throws Exception {
        System.out.println(tink() + springSecurity() + commonsAndGuava() + passwordLibs());
        System.out.println(jasyptAndShiro() + blockchain() + providers() + androidKeystore().getAlgorithm() + jose());
    }
}
