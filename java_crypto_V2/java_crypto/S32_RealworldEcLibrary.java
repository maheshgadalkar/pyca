/*
 * Copyright 2020 Acme Ledger Labs.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing permissions and limitations.
 */
package com.acme.cryptoscan;

/*
 * Scenario s32 - realworld_ec_library
 * Low-level secp256k1 ECDSA / ECDH / public-key-recovery library built on the BouncyCastle
 * lightweight API. Algorithms are carried mostly by CLASS and TYPE names (SHA256Digest, ECDSASigner,
 * HMacDSAKCalculator, ECDHBasicAgreement, SecP256K1Curve, FixedPointCombMultiplier, a statically
 * imported keccak256) rather than by strings. A few strings remain: "ECDSA", "secp256k1", "BC".
 */

import static com.google.common.base.Preconditions.checkArgument;
import static com.google.common.base.Preconditions.checkNotNull;
import static com.google.common.base.Preconditions.checkState;
import static com.acme.cryptoscan.S32_RealworldEcLibrary.Parameters.CURVE;
import static com.acme.cryptoscan.hash.Hash.keccak256; // [USED]

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import javax.security.auth.Destroyable;

import org.bouncycastle.asn1.sec.SECNamedCurves; // [USED]
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9IntegerConverter;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement; // [USED]
import org.bouncycastle.crypto.digests.SHA256Digest; // [USED]
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner; // [USED]
import org.bouncycastle.crypto.signers.HMacDSAKCalculator; // [USED]
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.math.ec.ECAlgorithms;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier; // [USED]
import org.bouncycastle.math.ec.custom.sec.SecP256K1Curve; // [USED]

/**
 * An elliptic-curve digital signature using the parameters used by Bitcoin and Ethereum, defined in
 * the Standards for Efficient Cryptography (SEC 2). Adapted from public Apache-2.0 implementations.
 *
 * <p>This class needs BouncyCastle on the class path and registered as a {@link java.security.Provider}.
 * Earlier drafts of the library used secp256r1 with SHA-512; that code was removed. [COMMENT]
 */
public final class S32_RealworldEcLibrary {

    private S32_RealworldEcLibrary() {}

    private static final String ALGORITHM = "ECDSA"; // [USED]
    private static final String CURVE_NAME = "secp256k1"; // [USED]
    private static final String PROVIDER = "BC"; // [USED]

    // Lazily initialised through the class-initialisation-on-demand idiom.
    public static final class Parameters {
        public static final ECDomainParameters CURVE;
        static final BigInteger CURVE_ORDER;
        static final BigInteger HALF_CURVE_ORDER;
        static final KeyPairGenerator KEY_PAIR_GENERATOR;
        static final X9IntegerConverter X_9_INTEGER_CONVERTER;

        static {
            try {
                Class.forName("org.bouncycastle.asn1.sec.SECNamedCurves"); // [USED]
            } catch (ClassNotFoundException e) {
                throw new IllegalStateException("BouncyCastle is not available on the classpath", e);
            }
            X9ECParameters params = SECNamedCurves.getByName(CURVE_NAME); // [USED]
            CURVE = new ECDomainParameters(params.getCurve(), params.getG(), params.getN(), params.getH());
            CURVE_ORDER = CURVE.getN();
            HALF_CURVE_ORDER = CURVE_ORDER.shiftRight(1);
            if (CURVE_ORDER.compareTo(SecP256K1Curve.q) >= 0) { // [USED]
                throw new IllegalStateException("secp256k1.n should be smaller than secp256k1.q, but is not");
            }
            try {
                KEY_PAIR_GENERATOR = KeyPairGenerator.getInstance(ALGORITHM, PROVIDER); // [USED]
            } catch (NoSuchProviderException e) {
                throw new IllegalStateException("BouncyCastleProvider is not available", e);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("Algorithm should be available but was not", e);
            }
            ECGenParameterSpec ecGenParameterSpec = new ECGenParameterSpec(CURVE_NAME); // [USED]
            try {
                KEY_PAIR_GENERATOR.initialize(ecGenParameterSpec, new SecureRandom());
            } catch (InvalidAlgorithmParameterException e) {
                throw new IllegalStateException("Algorithm parameter should be available but was not", e);
            }
            X_9_INTEGER_CONVERTER = new X9IntegerConverter();
        }
    }

    // Decompress a compressed public key (x co-ordinate and low bit of y).
    private static ECPoint decompressKey(BigInteger xBN, boolean yBit) {
        byte[] compEnc = Parameters.X_9_INTEGER_CONVERTER
                .integerToBytes(xBN, 1 + Parameters.X_9_INTEGER_CONVERTER.getByteLength(Parameters.CURVE.getCurve()));
        compEnc[0] = (byte) (yBit ? 0x03 : 0x02);
        try {
            return Parameters.CURVE.getCurve().decodePoint(compEnc);
        } catch (IllegalArgumentException e) {
            return null; // the compressed key was invalid
        }
    }

    /**
     * Given the components of a signature and a selector value, recover the public key that
     * generated the signature (SEC1 v2 section 4.1.6). The recovery id v is 0 or 1 on this curve.
     */
    private static BigInteger recoverFromSignature(int v, BigInteger r, BigInteger s, byte[] messageHash) {
        assert (v == 0 || v == 1);
        assert (r.signum() >= 0);
        assert (s.signum() >= 0);
        assert (messageHash != null);

        ECPoint rPoint = decompressKey(r, (v & 1) == 1);
        if (rPoint == null || !rPoint.multiply(Parameters.CURVE_ORDER).isInfinity()) {
            return null;
        }

        BigInteger e = new BigInteger(1, messageHash);
        BigInteger eInv = BigInteger.ZERO.subtract(e).mod(Parameters.CURVE_ORDER);
        BigInteger rInv = r.modInverse(Parameters.CURVE_ORDER);
        BigInteger srInv = rInv.multiply(s).mod(Parameters.CURVE_ORDER);
        BigInteger eInvrInv = rInv.multiply(eInv).mod(Parameters.CURVE_ORDER);
        ECPoint q = ECAlgorithms.sumOfTwoMultiplies(Parameters.CURVE.getG(), eInvrInv, rPoint, srInv);
        if (q.isInfinity()) {
            return null;
        }
        byte[] qBytes = q.getEncoded(false);
        return new BigInteger(1, Arrays.copyOfRange(qBytes, 1, qBytes.length)); // drop the 0x04 prefix
    }

    /** Signs the keccak-256 hash of the data. */
    public static Signature sign(byte[] data, KeyPair keyPair) {
        return signHashed(keccak256(data), keyPair); // [USED]
    }

    /** Signs an already-hashed message with deterministic (RFC 6979) ECDSA. */
    public static Signature signHashed(byte[] hash, KeyPair keyPair) {
        ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest())); // [USED]

        ECPrivateKeyParameters privKey =
                new ECPrivateKeyParameters(new BigInteger(1, keyPair.secretKey().bytesArray()), Parameters.CURVE);
        signer.init(true, privKey);

        BigInteger[] components = signer.generateSignature(hash);
        BigInteger r = components[0];
        BigInteger s = components[1];

        // Low-S normalisation: (r, s) and (r, n - s) both verify; only the canonical form is accepted.
        if (s.compareTo(Parameters.HALF_CURVE_ORDER) > 0) {
            s = Parameters.CURVE_ORDER.subtract(s);
        }

        // Work backwards to find the recovery id.
        int recId = -1;
        BigInteger publicKeyBI = new BigInteger(1, keyPair.publicKey().bytesArray());
        for (int i = 0; i < 2; i++) {
            BigInteger k = recoverFromSignature(i, r, s, hash);
            if (k != null && k.equals(publicKeyBI)) {
                recId = i;
                break;
            }
        }
        if (recId == -1) {
            throw new RuntimeException("Unexpected error - could not construct a recoverable key.");
        }
        return new Signature((byte) recId, r, s);
    }

    public static boolean verify(byte[] data, Signature signature, PublicKey publicKey) {
        return verifyHashed(keccak256(data), signature, publicKey); // [USED]
    }

    public static boolean verifyHashed(byte[] hash, Signature signature, PublicKey publicKey) {
        ECDSASigner signer = new ECDSASigner(); // [USED]
        byte[] toDecode = new byte[65];
        toDecode[0] = 4;
        System.arraycopy(publicKey.bytesArray(), 0, toDecode, 1, 64);
        ECPublicKeyParameters params =
                new ECPublicKeyParameters(Parameters.CURVE.getCurve().decodePoint(toDecode), Parameters.CURVE);
        signer.init(false, params);
        try {
            return signer.verifySignature(hash, signature.r, signature.s);
        } catch (NullPointerException e) {
            // A library bug can raise an NPE for specially crafted signatures; treat as invalid.
            return false;
        }
    }

    /** ECDH key agreement; returns the 32-byte shared secret. */
    public static byte[] calculateKeyAgreement(SecretKey privKey, PublicKey theirPubKey) {
        checkArgument(privKey != null, "missing private key");
        checkArgument(theirPubKey != null, "missing remote public key");

        ECPrivateKeyParameters privKeyP =
                new ECPrivateKeyParameters(new BigInteger(1, privKey.bytesArray()), Parameters.CURVE);
        ECPublicKeyParameters pubKeyP = new ECPublicKeyParameters(theirPubKey.asEcPoint(), Parameters.CURVE);

        ECDHBasicAgreement agreement = new ECDHBasicAgreement(); // [USED]
        agreement.init(privKeyP);
        BigInteger shared = agreement.calculateAgreement(pubKeyP);
        byte[] raw = shared.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    // ------------------------------------------------------------------------------------------
    // Key and signature value types
    // ------------------------------------------------------------------------------------------

    /** A secp256k1 private key. */
    public static class SecretKey implements Destroyable {

        private byte[] keyBytes;

        @Override
        public void destroy() {
            if (keyBytes != null) {
                byte[] b = keyBytes;
                keyBytes = null;
                Arrays.fill(b, (byte) 0); // zeroise
            }
        }

        public static SecretKey fromInteger(BigInteger key) {
            checkNotNull(key);
            byte[] bytes = key.toByteArray();
            int offset = 0;
            while (bytes[offset] == 0) {
                ++offset;
            }
            if ((bytes.length - offset) > 32) {
                throw new IllegalArgumentException("key integer is too large");
            }
            byte[] padded = new byte[32];
            System.arraycopy(bytes, offset, padded, 32 - (bytes.length - offset), bytes.length - offset);
            return new SecretKey(padded);
        }

        public static SecretKey fromBytes(byte[] bytes) {
            checkArgument(bytes.length == 32, "secret key must be 32 bytes");
            return new SecretKey(bytes.clone());
        }

        /** Loads a hex-encoded key from a file; transfers go through buffers that are wiped afterwards. */
        public static SecretKey load(Path file) throws IOException {
            ByteBuffer byteBuffer = ByteBuffer.allocate(65);
            CharBuffer charBuffer = CharBuffer.allocate(64);
            try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
                while (byteBuffer.hasRemaining() && channel.read(byteBuffer) > 0) {
                    // no body
                }
                if (byteBuffer.remaining() > 1) {
                    throw new IOException("invalid key file");
                }
                byteBuffer.flip();
                for (int i = 0; i < 64; ++i) {
                    charBuffer.put((char) byteBuffer.get());
                }
                charBuffer.flip();
                return fromBytes(hexToBytes(charBuffer));
            } finally {
                Arrays.fill(byteBuffer.array(), (byte) 0);
                Arrays.fill(charBuffer.array(), (char) 0);
            }
        }

        private SecretKey(byte[] bytes) {
            checkNotNull(bytes);
            this.keyBytes = bytes;
        }

        public void store(Path file) throws IOException {
            checkState(keyBytes != null, "SecretKey has been destroyed");
            byte[] hex = bytesToHex(keyBytes).getBytes();
            try {
                java.nio.file.Files.write(file, hex);
            } finally {
                Arrays.fill(hex, (byte) 0);
            }
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof SecretKey)) {
                return false;
            }
            checkState(keyBytes != null, "SecretKey has been destroyed");
            return java.security.MessageDigest.isEqual(this.keyBytes, ((SecretKey) obj).keyBytes);
        }

        @Override
        public int hashCode() {
            checkState(keyBytes != null, "SecretKey has been destroyed");
            return Arrays.hashCode(keyBytes); // [FP] Java hashCode, not a digest
        }

        public byte[] bytesArray() {
            checkState(keyBytes != null, "SecretKey has been destroyed");
            return keyBytes;
        }
    }

    /** A secp256k1 public key (64 bytes: x || y). */
    public static class PublicKey {

        private static final int BYTE_LENGTH = 64;
        private final byte[] keyBytes;

        public static PublicKey fromSecretKey(SecretKey secretKey) {
            BigInteger privKey = new BigInteger(1, secretKey.bytesArray());
            if (privKey.bitLength() > Parameters.CURVE_ORDER.bitLength()) {
                privKey = privKey.mod(Parameters.CURVE_ORDER);
            }
            ECPoint point = new FixedPointCombMultiplier().multiply(Parameters.CURVE.getG(), privKey); // [USED]
            return new PublicKey(Arrays.copyOfRange(point.getEncoded(false), 1, 65));
        }

        public static PublicKey fromBytes(byte[] bytes) {
            return new PublicKey(bytes);
        }

        public static PublicKey fromInteger(BigInteger value) {
            checkNotNull(value);
            byte[] backing = value.toByteArray();
            byte[] out = new byte[BYTE_LENGTH];
            if (backing.length >= BYTE_LENGTH) {
                System.arraycopy(backing, backing.length - BYTE_LENGTH, out, 0, BYTE_LENGTH);
            } else {
                System.arraycopy(backing, 0, out, BYTE_LENGTH - backing.length, backing.length);
            }
            return new PublicKey(out);
        }

        /** Recovers the signer's public key from a signature over the keccak-256 hash of the data. */
        public static PublicKey recoverFromSignature(byte[] data, Signature signature) {
            return recoverFromHashAndSignature(keccak256(data), signature); // [USED]
        }

        public static PublicKey recoverFromHashAndSignature(byte[] hash, Signature signature) {
            BigInteger publicKeyBI = S32_RealworldEcLibrary.recoverFromSignature(signature.v(), signature.r(), signature.s(), hash);
            return (publicKeyBI != null) ? fromInteger(publicKeyBI) : null;
        }

        private PublicKey(byte[] bytes) {
            checkNotNull(bytes);
            checkArgument(bytes.length == BYTE_LENGTH, "Key must be %s bytes long, got %s", BYTE_LENGTH, bytes.length);
            this.keyBytes = bytes;
        }

        @Override
        public boolean equals(Object other) {
            if (!(other instanceof PublicKey)) {
                return false;
            }
            return Arrays.equals(this.keyBytes, ((PublicKey) other).keyBytes);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(keyBytes); // [FP] Java hashCode, not a digest
        }

        public byte[] bytesArray() {
            return keyBytes;
        }

        public ECPoint asEcPoint() {
            byte[] val = new byte[65];
            val[0] = 0x04; // uncompressed-point prefix
            System.arraycopy(keyBytes, 0, val, 1, 64);
            return CURVE.getCurve().decodePoint(val);
        }

        public String toHexString() {
            return "0x" + bytesToHex(keyBytes);
        }
    }

    /** A secp256k1 key pair. */
    public static class KeyPair {

        private final SecretKey secretKey;
        private final PublicKey publicKey;

        public static KeyPair create(SecretKey secretKey, PublicKey publicKey) {
            return new KeyPair(secretKey, publicKey);
        }

        public static KeyPair fromSecretKey(SecretKey secretKey) {
            return new KeyPair(secretKey, PublicKey.fromSecretKey(secretKey));
        }

        /** Generates a new key pair; entropy is drawn from the platform secure random. */
        public static KeyPair random() {
            java.security.KeyPair rawKeyPair = Parameters.KEY_PAIR_GENERATOR.generateKeyPair();
            BCECPrivateKey privateKey = (BCECPrivateKey) rawKeyPair.getPrivate();
            BCECPublicKey publicKey = (BCECPublicKey) rawKeyPair.getPublic();

            BigInteger privateKeyValue = privateKey.getD();
            byte[] publicKeyBytes = publicKey.getQ().getEncoded(false);
            BigInteger publicKeyValue = new BigInteger(1, Arrays.copyOfRange(publicKeyBytes, 1, publicKeyBytes.length));
            return new KeyPair(SecretKey.fromInteger(privateKeyValue), PublicKey.fromInteger(publicKeyValue));
        }

        public static KeyPair load(Path file) throws IOException {
            return fromSecretKey(SecretKey.load(file));
        }

        private KeyPair(SecretKey secretKey, PublicKey publicKey) {
            checkNotNull(secretKey);
            checkNotNull(publicKey);
            this.secretKey = secretKey;
            this.publicKey = publicKey;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(secretKey, publicKey); // [FP] Java hashCode, not a digest
        }

        @Override
        public boolean equals(Object other) {
            if (!(other instanceof KeyPair)) {
                return false;
            }
            KeyPair that = (KeyPair) other;
            return this.secretKey.equals(that.secretKey) && this.publicKey.equals(that.publicKey);
        }

        public SecretKey secretKey() {
            return secretKey;
        }

        public PublicKey publicKey() {
            return publicKey;
        }

        public void store(Path file) throws IOException {
            secretKey.store(file);
        }
    }

    /** A secp256k1 recoverable signature: 32-byte r, 32-byte s and a one-byte recovery id v. */
    public static class Signature {

        private final byte v;
        private final BigInteger r;
        private final BigInteger s;

        public static Signature fromBytes(byte[] bytes) {
            checkNotNull(bytes);
            checkArgument(bytes.length == 65, "Signature must be 65 bytes, but got %s instead", bytes.length);
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(bytes, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(bytes, 32, 64));
            return new Signature(bytes[64], r, s);
        }

        public static Signature create(byte v, BigInteger r, BigInteger s) {
            return new Signature(v, r, s);
        }

        Signature(byte v, BigInteger r, BigInteger s) {
            checkArgument(v == 0 || v == 1, "Invalid v-value, should be 0 or 1, got %s", v);
            checkNotNull(r);
            checkNotNull(s);
            checkArgument(
                    r.compareTo(BigInteger.ONE) >= 0 && r.compareTo(Parameters.CURVE_ORDER) < 0,
                    "Invalid r-value, should be >= 1 and < %s, got %s", Parameters.CURVE_ORDER, r);
            checkArgument(
                    s.compareTo(BigInteger.ONE) >= 0 && s.compareTo(Parameters.CURVE_ORDER) < 0,
                    "Invalid s-value, should be >= 1 and < %s, got %s", Parameters.CURVE_ORDER, s);
            this.v = v;
            this.r = r;
            this.s = s;
        }

        public byte v() {
            return v;
        }

        public BigInteger r() {
            return r;
        }

        public BigInteger s() {
            return s;
        }

        /** The canonical form has s less than or equal to half the curve order. */
        public boolean isCanonical() {
            return s.compareTo(Parameters.HALF_CURVE_ORDER) <= 0;
        }

        @Override
        public boolean equals(Object other) {
            if (!(other instanceof Signature)) {
                return false;
            }
            Signature that = (Signature) other;
            return this.r.equals(that.r) && this.s.equals(that.s) && this.v == that.v;
        }

        public byte[] bytes() {
            byte[] out = new byte[65];
            byte[] rb = to32(r);
            byte[] sb = to32(s);
            System.arraycopy(rb, 0, out, 0, 32);
            System.arraycopy(sb, 0, out, 32, 32);
            out[64] = v;
            return out;
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(r, s, v); // [FP] Java hashCode, not a digest
        }

        @Override
        public String toString() {
            return "Signature{" + "r=" + r + ", s=" + s + ", v=" + v + '}';
        }
    }

    // ------------------------------------------------------------------------------------------
    // Small utilities
    // ------------------------------------------------------------------------------------------

    private static byte[] to32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    private static byte[] hexToBytes(CharSequence hex) {
        int n = hex.length();
        byte[] out = new byte[n / 2];
        for (int i = 0; i < n; i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
