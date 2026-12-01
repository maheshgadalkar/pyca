package com.acme.cryptoscan;

/*
 * Scenario s23 - tests_and_fixtures
 * JUnit 5 suite for the checksum service: parametrised tests over an algorithm list, known-answer
 * vectors held as hex literals, Mockito mocks of crypto APIs, and a disabled test.
 */

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

public class S23_TestsAndFixtures {

    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] EMPTY = new byte[0];
    private static final byte[] ABC = "abc".getBytes(StandardCharsets.UTF_8);

    // ---- known-answer vectors (hex literals only) -----------------------------------------------------
    static final String SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; // [FP]
    static final String SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; // [FP]
    static final String MD5_EMPTY = "d41d8cd98f00b204e9800998ecf8427e"; // [FP]
    static final String SHA1_ABC = "a9993e364706816aba3e25717850c26c9cd0d89d"; // [FP]
    static final String SHA3_256_EMPTY = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"; // [FP]
    static final String HMAC_SHA256_RFC4231_1 = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"; // [FP]

    @BeforeAll
    static void registerProviders() {
        java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
    }

    // ---- parametrised over an algorithm list -------------------------------------------------------------
    @ParameterizedTest
    @ValueSource(strings = {"MD5", "SHA-1", "SHA-256", "SHA-512", "SHA3-256", "SHA-512/256"}) // [USED]
    void everyDigestProducesOutput(String algorithm) throws Exception {
        MessageDigest md = MessageDigest.getInstance(algorithm); // [USED]
        assertTrue(md.digest(ABC).length >= 16); // [USED]
    }

    @ParameterizedTest
    @CsvSource({
            "SHA-256, e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // [USED]
            "MD5, d41d8cd98f00b204e9800998ecf8427e", // [USED]
            "SHA3-256, a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" // [USED]
    })
    void knownAnswerEmptyInput(String algorithm, String expectedHex) throws Exception {
        assertEquals(expectedHex, HEX.formatHex(MessageDigest.getInstance(algorithm).digest(EMPTY))); // [USED]
    }

    static Stream<Arguments> macVectors() {
        return Stream.of(
                Arguments.of("HmacSHA256", 32), // [USED]
                Arguments.of("HmacSHA512", 64), // [USED]
                Arguments.of("HmacSHA1", 20), // [USED]
                Arguments.of("HmacMD5", 16) // [USED]
        );
    }

    @ParameterizedTest
    @MethodSource("macVectors")
    void macLengths(String algorithm, int expectedLength) throws Exception {
        Mac mac = Mac.getInstance(algorithm); // [USED]
        mac.init(new SecretKeySpec(new byte[20], algorithm)); // [USED]
        assertEquals(expectedLength, mac.doFinal(ABC).length); // [USED]
    }

    @Test
    @DisplayName("SHA-256 of 'abc' matches FIPS 180-4 vector")
    void sha256Abc() throws Exception {
        byte[] out = MessageDigest.getInstance("SHA-256").digest(ABC); // [USED]
        assertEquals(SHA256_ABC, HEX.formatHex(out)); // [FP]
    }

    @Test
    void sha1AbcVector() throws Exception {
        assertEquals(SHA1_ABC, HEX.formatHex(MessageDigest.getInstance("SHA-1").digest(ABC))); // [USED]
    }

    @Test
    void rfc4231Case1() throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(new SecretKeySpec(HEX.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), "HmacSHA256")); // [USED]
        byte[] out = mac.doFinal("Hi There".getBytes(StandardCharsets.UTF_8)); // [USED]
        assertEquals(HMAC_SHA256_RFC4231_1, HEX.formatHex(out)); // [FP]
    }

    @Test
    void unknownAlgorithmIsRejected() {
        assertThrows(NoSuchAlgorithmException.class, () -> MessageDigest.getInstance("SHA-257")); // [FP]
    }

    // ---- mocks of crypto APIs -------------------------------------------------------------------------------------
    interface DigestPort {
        byte[] digest(String algorithm, byte[] data);
    }

    @Test
    void serviceUsesInjectedDigestPort() {
        DigestPort port = mock(DigestPort.class); // [FP]
        when(port.digest(any(), any())).thenReturn(HEX.parseHex(SHA256_EMPTY)); // [FP]
        byte[] out = port.digest("SHA-256", EMPTY); // [FP]
        assertEquals(32, out.length);
    }

    @Test
    void mockedCipherNeverTouchesRealCrypto() throws Exception {
        Cipher cipher = mock(Cipher.class); // [FP]
        when(cipher.doFinal(any())).thenReturn(new byte[16]); // [FP]
        when(cipher.getAlgorithm()).thenReturn("AES/GCM/NoPadding"); // [FP]
        assertEquals(16, cipher.doFinal(ABC).length); // [FP]
    }

    @Test
    void mockedMessageDigest() throws Exception {
        MessageDigest md = mock(MessageDigest.class); // [FP]
        when(md.digest(any())).thenReturn(HEX.parseHex(MD5_EMPTY)); // [FP]
        assertArrayEquals(HEX.parseHex(MD5_EMPTY), md.digest(EMPTY)); // [FP]
    }

    // ---- skipped -----------------------------------------------------------------------------------------------------
    @Disabled("Whirlpool vectors pending BC 1.80 upgrade")
    @Test
    void whirlpoolVector() throws Exception {
        MessageDigest md = MessageDigest.getInstance("WHIRLPOOL", "BC"); // [DEAD]
        assertNotNull(md.digest(ABC)); // [DEAD]
    }

    @Disabled("RIPEMD-160 is not part of the supported set any more")
    @ParameterizedTest
    @ValueSource(strings = {"RIPEMD160", "RIPEMD256"}) // [DEAD]
    void ripemdFamily(String algorithm) throws Exception {
        assertNotNull(MessageDigest.getInstance(algorithm, "BC").digest(ABC)); // [DEAD]
    }

    @Test
    void fixturesAreWellFormedHex() {
        List<String> fixtures = List.of(SHA256_EMPTY, SHA256_ABC, MD5_EMPTY, SHA1_ABC, SHA3_256_EMPTY); // [FP]
        for (String f : fixtures) {
            assertTrue(f.matches("[0-9a-f]+"));
        }
    }
}
