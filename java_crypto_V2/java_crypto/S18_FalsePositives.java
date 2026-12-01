package com.acme.cryptoscan;

/*
 * Scenario s18 - false_positives
 * Catalogue / search micro-service with NO cryptographic operation at all. Every "hash", "cipher",
 * "AES", "DES", "RSA", digest-looking hex string, checksum, encoding, UUID and column name here is [COMMENT]
 * bait. One crypto import is present and never used.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest; // [UNUSED]
import java.util.Base64; // [FP]
import java.util.BitSet;
import java.util.HashMap; // [FP]
import java.util.HashSet; // [FP]
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID; // [FP]
import java.util.regex.Pattern;
import java.util.zip.Adler32; // [FP]
import java.util.zip.CRC32; // [FP]
import java.util.zip.CRC32C; // [FP]
import java.util.zip.GZIPOutputStream; // [FP]

import com.google.common.hash.BloomFilter; // [FP]
import com.google.common.hash.Funnels; // [FP]
import com.google.common.hash.Hashing; // [FP]

public final class S18_FalsePositives {

    // ---- "hash" that is Java hashCode / hash tables ------------------------------------------------- // [COMMENT]
    record Product(String sku, String name) {
        @Override
        public int hashCode() { return Objects.hash(sku, name); } // [FP]
    }

    private static final Map<String, Product> CATALOGUE = new HashMap<>(); // [FP]
    private static final Set<String> SEEN_SKUS = new HashSet<>(); // [FP]
    private static final Map<String, Object> ROUTE_HASH = Map.of("hash", "#/products", "hashRouter", true); // [FP]

    static int bucketFor(Product p, int buckets) {
        return Math.floorMod(p.hashCode(), buckets); // [FP]
    }

    // ---- consistent hashing ring, geohash, perceptual hash, bloom filter ----------------------------------
    private static final SortedMap<Integer, String> RING = new TreeMap<>();

    static void addNode(String node) {
        for (int i = 0; i < 64; i++) {
            RING.put(Hashing.murmur3_32_fixed().hashString(node + "#" + i, StandardCharsets.UTF_8).asInt(), node); // [FP]
        }
    }

    static String nodeFor(String key) {
        int h = Hashing.murmur3_32_fixed().hashString(key, StandardCharsets.UTF_8).asInt(); // [FP]
        SortedMap<Integer, String> tail = RING.tailMap(h);
        return tail.isEmpty() ? RING.get(RING.firstKey()) : tail.get(tail.firstKey());
    }

    static String geohash(double lat, double lon, int precision) { // [FP]
        String base32 = "0123456789bcdefghjkmnpqrstuvwxyz"; // [FP]
        StringBuilder sb = new StringBuilder();
        double[] latR = {-90, 90}, lonR = {-180, 180};
        boolean even = true;
        int bit = 0, ch = 0;
        while (sb.length() < precision) {
            double[] r = even ? lonR : latR;
            double v = even ? lon : lat;
            double mid = (r[0] + r[1]) / 2;
            if (v > mid) { ch |= 1 << (4 - bit); r[0] = mid; } else { r[1] = mid; }
            even = !even;
            if (bit < 4) bit++; else { sb.append(base32.charAt(ch)); bit = 0; ch = 0; }
        }
        return sb.toString();
    }

    static long perceptualHash(int[][] grey8x8) { // [FP]
        long avg = 0;
        for (int[] row : grey8x8) for (int v : row) avg += v;
        avg /= 64;
        long bits = 0;
        for (int[] row : grey8x8) for (int v : row) bits = (bits << 1) | (v > avg ? 1 : 0);
        return bits; // dHash / aHash style fingerprint [FP]
    }

    private static final BloomFilter<CharSequence> SEEN = BloomFilter.create(Funnels.stringFunnel(StandardCharsets.UTF_8), 100_000); // [FP]

    // ---- checksums --------------------------------------------------------------------------------------------
    static long crc32(byte[] data) { CRC32 c = new CRC32(); c.update(data); return c.getValue(); } // [FP]
    static long crc32c(byte[] data) { CRC32C c = new CRC32C(); c.update(data); return c.getValue(); } // [FP]
    static long adler32(byte[] data) { Adler32 a = new Adler32(); a.update(data); return a.getValue(); } // [FP]
    static int crc16(byte[] data) { int crc = 0xFFFF; for (byte b : data) { crc ^= (b & 0xFF) << 8; for (int i = 0; i < 8; i++) crc = (crc & 0x8000) != 0 ? (crc << 1) ^ 0x1021 : crc << 1; } return crc & 0xFFFF; } // [FP]
    static int crc8(byte[] data) { int crc = 0; for (byte b : data) { crc ^= b; for (int i = 0; i < 8; i++) crc = (crc & 0x80) != 0 ? ((crc << 1) ^ 0x07) & 0xFF : (crc << 1) & 0xFF; } return crc; } // [FP]
    static long crc64(byte[] data) { return Hashing.crc32().hashBytes(data).padToLong() ^ 0x42F0E1EBA9EA3693L; } // [FP]

    static int fletcher16(byte[] data) { int a = 0, b = 0; for (byte d : data) { a = (a + (d & 0xFF)) % 255; b = (b + a) % 255; } return (b << 8) | a; } // [FP]
    static long fnv1a64(String s) { long h = 0xcbf29ce484222325L; for (char c : s.toCharArray()) { h ^= c; h *= 0x100000001b3L; } return h; } // [FP]
    static long djb2(String s) { long h = 5381; for (char c : s.toCharArray()) h = ((h << 5) + h) + c; return h; } // [FP]
    static long sdbm(String s) { long h = 0; for (char c : s.toCharArray()) h = c + (h << 6) + (h << 16) - h; return h; } // [FP]
    static int jenkinsOneAtATime(byte[] key) { int h = 0; for (byte b : key) { h += b & 0xFF; h += h << 10; h ^= h >>> 6; } h += h << 3; h ^= h >>> 11; h += h << 15; return h; } // [FP]
    static String murmur128(String s) { return Hashing.murmur3_128().hashString(s, StandardCharsets.UTF_8).toString(); } // [FP]
    static long xxhash(byte[] data) { return new org.apache.commons.codec.digest.XXHash32().getValue() ^ data.length; } // [FP]
    static long cityHash(String s) { return Hashing.farmHashFingerprint64().hashString(s, StandardCharsets.UTF_8).asLong(); } // [FP]
    static long sipHashNonKeyedLookalike(String s) { return Hashing.goodFastHash(64).hashString(s, StandardCharsets.UTF_8).asLong(); } // [FP]

    static boolean luhn(String cardNumber) { // [FP]
        int sum = 0;
        boolean alt = false;
        for (int i = cardNumber.length() - 1; i >= 0; i--) {
            int n = cardNumber.charAt(i) - '0';
            if (alt) { n *= 2; if (n > 9) n -= 9; }
            sum += n;
            alt = !alt;
        }
        return sum % 10 == 0;
    }

    // ---- encodings and "ciphers" that are not cryptography ------------------------------------------------------
    static String encrypt(String s) { return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8)); } // [FP]
    static String decrypt(String s) { return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8); } // [FP]
    static String base32Encode(byte[] b) { return new org.apache.commons.codec.binary.Base32().encodeAsString(b); } // [FP]
    static String base58(byte[] b) { return new java.math.BigInteger(1, b).toString(36); } // [FP]
    static String hex(byte[] b) { return java.util.HexFormat.of().formatHex(b); } // [FP]
    static String urlEncode(String s) { return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8); } // [FP]
    static String rot13(String s) { StringBuilder sb = new StringBuilder(); for (char c : s.toCharArray()) { if (c >= 'a' && c <= 'z') sb.append((char) ('a' + (c - 'a' + 13) % 26)); else if (c >= 'A' && c <= 'Z') sb.append((char) ('A' + (c - 'A' + 13) % 26)); else sb.append(c); } return sb.toString(); } // [FP]
    static String caesarCipher(String s, int shift) { StringBuilder sb = new StringBuilder(); for (char c : s.toCharArray()) sb.append(Character.isLetter(c) ? (char) ('a' + (Character.toLowerCase(c) - 'a' + shift) % 26) : c); return sb.toString(); } // [FP]
    static byte[] xorCipher(byte[] data, byte key) { byte[] out = new byte[data.length]; for (int i = 0; i < data.length; i++) out[i] = (byte) (data[i] ^ key); return out; } // [FP]

    static byte[] gzip(byte[] data) throws java.io.IOException { // [FP]
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(bos)) { gz.write(data); } // [FP]
        return bos.toByteArray();
    }

    // ---- identifiers, paths, columns, tickers, fixtures ---------------------------------------------------------
    static String newOrderId() { return UUID.randomUUID().toString(); } // [FP]
    static final String CHECKSUM_FILE = "/var/lib/acme/releases/md5sum.txt"; // [FP]
    static final String MANIFEST_FILE = "dist/sha256sum.txt"; // [FP]
    static final String PASSWORD_COLUMN = "password_hash"; // [FP]
    static final String GIT_COMMIT_SHA = "9f3c2a1e7b4d6f8a0c1e2d3f4a5b6c7d8e9f0a1b"; // [FP]
    static final String AIRPORT_AES = "AES"; // IATA code for Aberdeen Regional, South Dakota [FP]
    static final String TICKER = "AES"; // AES Corporation on the NYSE [FP]
    static final String DES_SYSTEM = "DES"; // Data Entry System module code [FP]
    static final String CACHE_KEY_AES = "aes_key:tenant:42"; // Redis key name, not a key [FP]
    static final String FIXTURE_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; // [FP]
    static final String FIXTURE_MD5_LOOKALIKE = "d41d8cd98f00b204e9800998ecf8427e"; // [FP]
    static final Pattern SHA256_PATTERN = Pattern.compile("^[a-f0-9]{64}$"); // [FP]
    static final Pattern MD5_PATTERN = Pattern.compile("^[a-f0-9]{32}$"); // [FP]
    static final String API_PATH = "/api/v1/hash"; // [FP]
    static final String HTML = "<input type=\"hidden\" name=\"csrf_hash\" data-cipher=\"none\">"; // [FP]
    static final String I18N_MESSAGE = "Your file was verified with SHA-256."; // [FP]
    static final String UNPARSED_JSON = "{\"algorithm\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}"; // [FP]
    static final String RSA_CONFERENCE = "Booth 1402 at RSA Conference 2027"; // [FP]
    static final List<String> SQL = List.of("SELECT id, password_hash FROM users WHERE email = ?", "CREATE INDEX idx_hash ON files (content_hash)"); // [FP]

    // ---- a function named sha256 that does not hash -------------------------------------------------------------------- // [COMMENT]
    static String sha256(String checksumFromClient) { // [FP]
        return SHA256_PATTERN.matcher(checksumFromClient).matches() ? checksumFromClient.toLowerCase() : null; // [FP]
    }

    // ---- "Cipher" as a game character ---------------------------------------------------------------------------------
    static final class Cipher { // [FP]
        final String name = "Cipher"; // [FP]
        int health = 100;
        void encryptSpell() { health -= 5; } // [FP]
    }

    static void log(String file) {
        System.out.println("using SHA-256 for " + file); // [FP]
    }

    public static void main(String[] args) throws Exception {
        Product p = new Product("SKU-1", "Widget");
        CATALOGUE.put(p.sku(), p); // [FP]
        SEEN_SKUS.add(p.sku()); // [FP]
        addNode("cache-a");
        byte[] data = "catalogue".getBytes(StandardCharsets.UTF_8);
        System.out.println(bucketFor(p, 16) + nodeFor("SKU-1") + geohash(52.5, 13.4, 7) + perceptualHash(new int[8][8]) + SEEN.mightContain("x")); // [FP]
        System.out.println(crc32(data) + crc32c(data) + adler32(data) + crc16(data) + crc8(data) + crc64(data) + fletcher16(data)); // [FP]
        System.out.println(fnv1a64("a") + djb2("a") + sdbm("a") + jenkinsOneAtATime(data) + murmur128("a") + xxhash(data) + cityHash("a") + sipHashNonKeyedLookalike("a")); // [FP]
        System.out.println(luhn("4111111111111111") + encrypt("x") + decrypt("eA==") + base32Encode(data) + base58(data) + hex(data) + urlEncode("a b")); // [FP]
        System.out.println(rot13("abc") + caesarCipher("abc", 3) + xorCipher(data, (byte) 7).length + gzip(data).length + newOrderId()); // [FP]
        System.out.println(sha256(FIXTURE_DIGEST) + new Cipher().name + ROUTE_HASH.size() + new BitSet(8).cardinality()); // [FP]
        log(CHECKSUM_FILE); // [FP]
    }
}
