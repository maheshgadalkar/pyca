package com.acme.cryptoscan;

/*
 * Scenario s14 (consumer A) - cross_file
 * Document-vault service. Never names an algorithm itself: every algorithm is reached only through
 * S14_CryptoHelper, which in turn reads S14_CryptoConfig (two levels of indirection).
 */

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.SecretKey;

public final class S14_ConsumerA {

    record StoredDocument(String id, byte[] sealed, byte[] checksum, byte[] tag) {}

    private final List<StoredDocument> vault = new ArrayList<>();
    private final SecretKey dataKey;
    private final byte[] macKey;

    S14_ConsumerA() throws Exception {
        this.dataKey = S14_CryptoHelper.newDataKey(); // [USED]
        this.macKey = new byte[32];
    }

    StoredDocument store(String id, String content) throws Exception {
        byte[] plain = content.getBytes(StandardCharsets.UTF_8);
        byte[] sealed = S14_CryptoHelper.seal(dataKey, plain); // [USED]
        byte[] checksum = S14_CryptoHelper.digest(plain); // [USED]
        byte[] tag = S14_CryptoHelper.hmac(macKey, sealed); // [USED]
        StoredDocument doc = new StoredDocument(id, sealed, checksum, tag);
        vault.add(doc);
        return doc;
    }

    byte[] archiveChecksum(String content) throws Exception {
        return S14_CryptoHelper.archiveDigest(content.getBytes(StandardCharsets.UTF_8)); // [USED]
    }

    String describe() {
        return "vault digest=" + S14_CryptoHelper.digestName() + " entries=" + vault.size(); // [USED]
    }

    public static void main(String[] args) throws Exception {
        S14_ConsumerA a = new S14_ConsumerA();
        StoredDocument d = a.store("doc-1", "quarterly-report");
        System.out.println(d.id() + d.sealed().length + d.checksum().length + d.tag().length);
        System.out.println(a.archiveChecksum("quarterly-report").length + a.describe());
    }
}
