package com.acme.cryptoscan;

/*
 * Scenario s14 - cross_file (driver)
 * Wires the two consumers together. Contains no algorithm literal of its own; everything the scanner
 * finds here must be resolved through S14_CryptoHelper and S14_CryptoConfig.
 */

public final class S14_CrossFile {

    private S14_CrossFile() {}

    public static void main(String[] args) throws Exception {
        S14_ConsumerA vault = new S14_ConsumerA();
        S14_ConsumerB tokens = new S14_ConsumerB();
        var doc = vault.store("doc-42", "payroll-2026-q1");
        byte[] token = tokens.issueToken("payroll-reader");
        byte[] verifier = tokens.deriveVerifier("hunter2".toCharArray(), new byte[16]);
        byte[] viaHelper = S14_CryptoHelper.digest(token); // [USED]
        System.out.println(doc.id() + token.length + verifier.length + viaHelper.length);
        System.out.println(vault.describe() + " / " + tokens.audit());
    }
}
