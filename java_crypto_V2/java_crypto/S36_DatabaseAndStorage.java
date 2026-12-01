package com.acme.cryptoscan;

/*
 * Scenario s36 - database_and_storage
 * Data-layer crypto expressed in Java: SQL strings that call database crypto functions (MySQL,
 * PostgreSQL pgcrypto, SQL Server, Oracle), MongoDB field-level-encryption algorithm names, SQLCipher
 * pragmas, disk / archive / office-document format settings, git object formats and blockchain
 * wallet derivation parameters. Most are strings handed to a driver, so detection must read SQL text.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class S36_DatabaseAndStorage {

    // --- SQL with database-side crypto ------------------------------------------------------------

    private static final String MYSQL_FIND_BY_TOKEN =
            "SELECT id FROM sessions WHERE token_hash = SHA2(?, 256)"; // [USED]

    private static final String MYSQL_INSERT_CARD =
            "INSERT INTO cards(pan_enc) VALUES (AES_ENCRYPT(?, UNHEX(SHA2(?, 512))))"; // [USED]

    private static final String PG_REGISTER =
            "INSERT INTO users(email, pw) VALUES (?, crypt(?, gen_salt('bf', 12)))"; // [USED]

    private static final String PG_FINGERPRINT =
            "SELECT encode(digest(?::bytea, 'sha256'), 'hex')"; // [USED]

    private static final String PG_SYMMETRIC =
            "SELECT pgp_sym_encrypt(?, ?, 'cipher-algo=aes256, s2k-digest-algo=sha512')"; // [USED]

    private static final String MSSQL_HASH =
            "SELECT HASHBYTES('SHA2_256', ?)"; // [USED]

    private static final String ORACLE_HASH =
            "SELECT DBMS_CRYPTO.HASH(UTL_RAW.CAST_TO_RAW(?), DBMS_CRYPTO.HASH_SH256) FROM dual"; // [USED]

    // Legacy report that still hashes e-mails with MD5 for a partner export.
    private static final String LEGACY_MD5_EXPORT =
            "SELECT MD5(lower(email)) FROM subscribers"; // [USED]

    // Declared for a planned migration; never prepared.
    private static final String PLANNED_SHA3 =
            "SELECT encode(digest(?::bytea, 'sha3-256'), 'hex')"; // [UNUSED]

    // A column name and a table name, not function calls:
    private static final String COLUMNS = "id, password_hash, md5_checksum, sha256_etag"; // [FP] column names

    private final Connection db;

    public S36_DatabaseAndStorage(Connection db) {
        this.db = db;
    }

    public boolean sessionExists(String token) throws SQLException {
        try (PreparedStatement ps = db.prepareStatement(MYSQL_FIND_BY_TOKEN)) { // [USED]
            ps.setString(1, token);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public void register(String email, String password) throws SQLException {
        try (PreparedStatement ps = db.prepareStatement(PG_REGISTER)) { // [USED]
            ps.setString(1, email);
            ps.setString(2, password);
            ps.executeUpdate();
        }
    }

    public String fingerprint(byte[] body) throws SQLException {
        try (PreparedStatement ps = db.prepareStatement(PG_FINGERPRINT)) { // [USED]
            ps.setBytes(1, body);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getString(1);
            }
        }
    }

    // --- client-side field-level encryption (MongoDB CSFLE style) ---------------------------------

    static final Map<String, String> FIELD_ENCRYPTION = Map.of(
            "ssn", "AEAD_AES_256_CBC_HMAC_SHA_512-Deterministic", // [USED]
            "notes", "AEAD_AES_256_CBC_HMAC_SHA_512-Random", // [USED]
            "legacyField", "AEAD_AES_128_CBC_HMAC_SHA_256-Random"); // [UNUSED]

    static String algorithmForField(String field) {
        return FIELD_ENCRYPTION.get(field);
    }

    // --- SQLCipher and embedded databases -----------------------------------------------------------

    static void configureSqlCipher(Connection c, String passphrase) throws SQLException {
        try (var st = c.createStatement()) {
            st.execute("PRAGMA key = '" + passphrase + "'");
            st.execute("PRAGMA cipher_page_size = 4096");
            st.execute("PRAGMA kdf_iter = 256000"); // [USED]
            st.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512"); // [USED]
            st.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512"); // [USED]
            st.execute("PRAGMA cipher = 'aes-256-cbc'"); // [USED]
        }
    }

    // --- storage formats and disk settings (configuration strings) -----------------------------------

    static final String LUKS_CIPHER = "aes-xts-plain64"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String LUKS_HASH = "sha256"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final int LUKS_KEY_BITS = 512; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String ARCHIVE_ENCRYPTION = "AES-256"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String PDF_LEGACY_ENCRYPTION = "RC4-128"; // [UNUSED]
    static final String OFFICE_AGILE = "AES-128 SHA-512 spinCount=100000"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String ZIP_LEGACY = "ZipCrypto"; // [UNUSED]

    // --- version control and wallets --------------------------------------------------------------------

    /** Git blob id: SHA-1 of "blob <len>\0<content>"; a repository using the sha256 object format differs. */
    static String gitBlobId(byte[] content) throws Exception {
        byte[] header = ("blob " + content.length + "\0").getBytes(StandardCharsets.UTF_8);
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // [USED]
        md.update(header);
        md.update(content);
        return toHex(md.digest());
    }

    static final String GIT_OBJECT_FORMAT = "sha256"; // [UNUSED] repository config value, never passed to a digest

    /** BIP39 seed: PBKDF2-HMAC-SHA512, 2048 iterations, salt "mnemonic" + passphrase. */
    static byte[] bip39Seed(String mnemonic, String passphrase) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(mnemonic.toCharArray(), ("mnemonic" + passphrase).getBytes(StandardCharsets.UTF_8), 2048, 512);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded(); // [USED]
    }

    /** Keystore v3 key derivation parameters used by wallets (scrypt + AES-128-CTR). */
    static final String WALLET_KDF = "scrypt"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final int WALLET_SCRYPT_N = 262144; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String WALLET_CIPHER = "aes-128-ctr"; // [UNUSED] config value only printed or logged, never passed to a crypto API
    static final String WALLET_ADDRESS_HASH = "Keccak-256"; // [UNUSED] config value only printed or logged, never passed to a crypto API

    static String describeStorage() {
        return "volumes: " + LUKS_CIPHER + "/" + LUKS_HASH + ", archives: " + ARCHIVE_ENCRYPTION;
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x));
        }
        return sb.toString();
    }
}
