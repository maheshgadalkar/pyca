/*
 * Copyright 2019 Acme Platform Services.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations.
 */
package com.acme.cryptoscan;

/*
 * Scenario s31 - realworld_utility_class
 * A shared "CommonUtils / StringUtils" module of the kind every enterprise code base has: padding,
 * regex replace, HTML escaping, template substitution, random-password generation, base64 helpers,
 * file IO, unicode normalisation. About 90 percent is not cryptography; the few crypto helpers are
 * buried in the middle. Several names are deliberately misleading (randomHash returns a UUID).
 */

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.AbstractMap.SimpleEntry;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class S31_RealworldUtilityClass {

    // Declared as the generic type, instantiated as the secure one.
    private static final Random RANDOM = new SecureRandom(); // [USED]

    private static final String UPPERCASE_ALPHA = stringRange('A', 'Z');
    private static final String LOWERCASE_ALPHA = stringRange('a', 'z');
    private static final String DIGITS = stringRange('0', '9');
    // Used in tests as well
    static final String SPECIAL = stringRange('!', '/');
    private static final String ALPHANUMERIC = UPPERCASE_ALPHA + LOWERCASE_ALPHA + DIGITS;

    static final Map<String, List<String>> TEMPLATE_ALLOWED_TAGS = Map.ofEntries(
            new SimpleEntry<>("BLOCKS", List.of("p", "div", "h1", "h2", "ul", "ol", "li")),
            new SimpleEntry<>("FORMATTING", List.of("b", "i", "u", "em", "strong")),
            new SimpleEntry<>("LINKS", List.of("a")),
            new SimpleEntry<>("TABLES", List.of("table", "tr", "td", "th")));

    public static final String HASH_ALGORITHM = "SHA-256"; // [USED]

    /**
     * Hashes a value with the default length of 32 bytes. Historically this method used MD5. [COMMENT]
     */
    public static String hash(String value) throws NoSuchAlgorithmException, DigestException {
        int length = 32;
        return hash(value, length);
    }

    @Deprecated
    public static String hash(String value, int length) throws NoSuchAlgorithmException, DigestException {
        byte[] inBytes = value.getBytes(StandardCharsets.UTF_8);
        byte[] outBytes = new byte[length];

        MessageDigest alg = MessageDigest.getInstance(HASH_ALGORITHM); // [USED]
        alg.update(inBytes);

        alg.digest(outBytes, 0, length);

        StringBuilder hexString = new StringBuilder();
        for (int i = 0; i < outBytes.length; i++) {
            String hex = Integer.toHexString(0xff & outBytes[i]);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }

    /**
     * Replaces all matches of a pattern. The default String.replaceAll does not support capture
     * groups in the replacement callback, which is why this helper exists.
     *
     * @param haystack    the string to search
     * @param needleRegex the regular expression
     * @param replacement the replacement text
     * @return the string with all matches replaced
     */
    public static String regexReplaceAll(String haystack, String needleRegex, String replacement) {
        Pattern pattern = Pattern.compile(needleRegex);
        Matcher matcher = pattern.matcher(haystack);
        return matcher.replaceAll(replacement);
    }

    public static String leftPad(String value, Long amount, String fillCharacter) {
        String fill = (fillCharacter == null || fillCharacter.isEmpty()) ? " " : fillCharacter;
        StringBuilder sb = new StringBuilder();
        while (sb.length() + value.length() < amount) {
            sb.append(fill);
        }
        return sb.append(value).toString();
    }

    public static String rightPad(String value, Long amount, String fillCharacter) {
        String fill = (fillCharacter == null || fillCharacter.isEmpty()) ? " " : fillCharacter;
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < amount) {
            sb.append(fill);
        }
        return sb.toString();
    }

    public static String randomString(int length) {
        return randomStringFromCharArray(length, ALPHANUMERIC.toCharArray());
    }

    public static String substituteTemplate(String template, Map<String, String> values, boolean htmlEncode) {
        return regexReplaceAll(template, "\\{([\\w./]+)\\}", (MatchResult match) -> {
            String path = match.group(1);
            String value = values.getOrDefault(path, "");
            return htmlEncode ? htmlEncode(value) : value;
        });
    }

    public static String regexReplaceAll(String source, String regexString, Function<MatchResult, String> replaceFunction) {
        if (source == null || source.trim().isEmpty()) { // avoid NPEs, save CPU
            return "";
        }
        StringBuffer resultString = new StringBuffer();
        Pattern regex = Pattern.compile(regexString);
        Matcher regexMatcher = regex.matcher(source);
        while (regexMatcher.find()) {
            MatchResult match = regexMatcher.toMatchResult();
            String value = replaceFunction.apply(match);
            regexMatcher.appendReplacement(resultString, Matcher.quoteReplacement(value));
        }
        regexMatcher.appendTail(resultString);
        return resultString.toString();
    }

    public static String htmlEncode(String value) {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    /** Returns a random identifier. The name says "hash" but this is a plain UUID, not a digest. */
    public static String randomHash() {
        return UUID.randomUUID().toString(); // [FP] name says hash, value is a UUID
    }

    public static String base64Decode(String encoded) {
        if (encoded == null) {
            return null;
        }
        return new String(Base64.getDecoder().decode(encoded.getBytes())); // [FP] encoding, not encryption
    }

    public static String base64Encode(String value) {
        if (value == null) {
            return null;
        }
        return Base64.getEncoder().encodeToString(value.getBytes()); // [FP] encoding, not encryption
    }

    public static String base64EncodeFile(Path file) throws IOException {
        if (file == null) {
            throw new IllegalArgumentException("Source file is null");
        }
        if (!Files.exists(file)) {
            throw new IllegalArgumentException("Source file does not exist");
        }
        return Base64.getEncoder().encodeToString(Files.readAllBytes(file)); // [FP] encoding, not encryption
    }

    public static void base64DecodeToFile(String encoded, Path target) throws IOException {
        if (target == null) {
            throw new IllegalArgumentException("Target file is null");
        }
        if (encoded == null) {
            throw new IllegalArgumentException("Source data is null");
        }
        byte[] decoded = Base64.getDecoder().decode(encoded.getBytes()); // [FP] encoding, not encryption
        try (InputStream in = new ByteArrayInputStream(decoded)) {
            Files.copy(in, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public static String stringFromFile(Path source) throws IOException {
        return stringFromFile(source, StandardCharsets.UTF_8);
    }

    public static String stringFromFile(Path source, Charset charset) throws IOException {
        if (source == null) {
            return null;
        }
        return new String(Files.readAllBytes(source), charset);
    }

    public static void stringToFile(String value, Path destination) throws IOException {
        stringToFile(value, destination, StandardCharsets.UTF_8);
    }

    public static void stringToFile(String value, Path destination, Charset charset) throws IOException {
        if (destination == null) {
            throw new IllegalArgumentException("Destination file is null");
        }
        if (value == null) {
            throw new IllegalArgumentException("Value to write is null");
        }
        Files.write(destination, value.getBytes(charset));
    }

    public static String htmlToPlainText(String html) {
        if (html == null) {
            return "";
        }
        String text = html.replaceAll("(?i)<br\\s*/?>", "\r\n")
                .replaceAll("(?i)</(p|div|li|tr|h[1-6])>", "\r\n")
                .replaceAll("<[^>]+>", "");
        return text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">");
    }

    /**
     * Returns a random strong password containing a minimum number of uppercase letters and digits
     * and an exact number of special characters.
     *
     * @param minLen        minimum length
     * @param maxLen        maximum length
     * @param noOfCapsAlpha minimum number of capitals
     * @param noOfDigits    minimum number of digits
     * @param noOfSplChars  exact number of special characters
     * @deprecated use the overload that also takes a lowercase count
     */
    @Deprecated
    public static String randomStrongPassword(int minLen, int maxLen, int noOfCapsAlpha, int noOfDigits, int noOfSplChars) {
        if (minLen > maxLen) {
            throw new IllegalArgumentException("Min. Length > Max. Length!");
        }
        if ((noOfCapsAlpha + noOfDigits + noOfSplChars) > minLen) {
            throw new IllegalArgumentException("Min. Length should be at least the sum of caps, digits and special characters");
        }
        return generatePassword(minLen, maxLen, noOfCapsAlpha, 0, noOfDigits, noOfSplChars);
    }

    public static String randomStrongPassword(int minLen, int maxLen, int noOfCapsAlpha, int noOfLowercaseAlpha, int noOfDigits, int noOfSplChars) {
        if (minLen > maxLen) {
            throw new IllegalArgumentException("Min. Length > Max. Length!");
        }
        if ((noOfCapsAlpha + noOfLowercaseAlpha + noOfDigits + noOfSplChars) > minLen) {
            throw new IllegalArgumentException("Min. Length should be at least the sum of all character classes");
        }
        return generatePassword(minLen, maxLen, noOfCapsAlpha, noOfLowercaseAlpha, noOfDigits, noOfSplChars);
    }

    private static String generatePassword(int minLen, int maxLen, int noOfCapsAlpha, int noOfLowercaseAlpha, int noOfDigits, int noOfSplChars) {
        String upperCaseLetters = randomStringFromCharArray(noOfCapsAlpha, UPPERCASE_ALPHA.toCharArray());
        String lowerCaseLetters = randomStringFromCharArray(noOfLowercaseAlpha, LOWERCASE_ALPHA.toCharArray());
        String numbers = randomStringFromCharArray(noOfDigits, DIGITS.toCharArray());
        String specialChar = randomStringFromCharArray(noOfSplChars, SPECIAL.toCharArray());

        final int fixedNumber = noOfCapsAlpha + noOfLowercaseAlpha + noOfDigits + noOfSplChars;
        final int lowerBound = minLen - fixedNumber;
        final int upperBound = maxLen - fixedNumber;
        String totalChars = randomStringFromCharArray(lowerBound, upperBound, ALPHANUMERIC.toCharArray());

        String combinedChars = upperCaseLetters
                .concat(lowerCaseLetters)
                .concat(numbers)
                .concat(specialChar)
                .concat(totalChars);
        List<Character> pwdChars = combinedChars.chars()
                .mapToObj(c -> (char) c)
                .collect(Collectors.toList());
        Collections.shuffle(pwdChars, RANDOM);
        return pwdChars.stream()
                .collect(StringBuilder::new, StringBuilder::append, StringBuilder::append)
                .toString();
    }

    private static String randomStringFromCharArray(int count, final char[] allowedChars) {
        if (count == 0) {
            return "";
        }
        if (count < 0) {
            throw new IllegalArgumentException("The requested length for the random string was negative: " + count);
        }
        if (allowedChars == null) {
            throw new IllegalArgumentException("The char array 'allowedChars' cannot be null.");
        }
        if (allowedChars.length == 0) {
            throw new IllegalArgumentException("The char array 'allowedChars' cannot be empty.");
        }
        StringBuilder builder = new StringBuilder();
        while (count-- > 0) {
            int index = RANDOM.nextInt(allowedChars.length);
            builder.append(allowedChars[index]);
        }
        return builder.toString();
    }

    private static String randomStringFromCharArray(int minLengthBound, int maxLengthBound, final char[] allowedChars) {
        if (minLengthBound == maxLengthBound) {
            return randomStringFromCharArray(minLengthBound, allowedChars);
        }
        if (minLengthBound > maxLengthBound) {
            throw new IllegalArgumentException("The minimum bound (" + minLengthBound + ") was larger than the maximum bound (" + maxLengthBound + ").");
        }
        final int randomLength = minLengthBound + RANDOM.nextInt(maxLengthBound - minLengthBound + 1);
        return randomStringFromCharArray(randomLength, allowedChars);
    }

    private static String stringRange(char begin, char end) {
        if (begin > end) {
            throw new IllegalArgumentException("The 'begin' character cannot be larger than the 'end' character.");
        }
        StringBuilder builder = new StringBuilder();
        while (begin <= end) {
            builder.append(begin++);
        }
        return builder.toString();
    }

    private static byte[] generateHmacSha256Bytes(String key, String valueToSign)
            throws UnsupportedEncodingException, IllegalStateException, InvalidKeyException, NoSuchAlgorithmException {
        SecretKeySpec secretKey = new SecretKeySpec(key.getBytes("UTF-8"), "HmacSHA256"); // [USED]
        Mac mac = Mac.getInstance("HmacSHA256"); // [USED]
        mac.init(secretKey);
        mac.update(valueToSign.getBytes("UTF-8"));
        return mac.doFinal();
    }

    public static String generateHmacSha256(String key, String valueToSign) {
        try {
            byte[] digest = generateHmacSha256Bytes(key, valueToSign);
            StringBuilder result = new StringBuilder();
            for (byte b : digest) {
                result.append(String.format("%02x", b));
            }
            return result.toString();
        } catch (UnsupportedEncodingException | IllegalStateException | InvalidKeyException | NoSuchAlgorithmException e) {
            throw new RuntimeException("Utils::generateHmacSha256::Unable to sign: " + e.getMessage(), e);
        }
    }

    public static String generateHmacSha256Base64(String key, String valueToSign) {
        try {
            return Base64.getEncoder().encodeToString(generateHmacSha256Bytes(key, valueToSign)); // [FP] encoding step only
        } catch (UnsupportedEncodingException | IllegalStateException | InvalidKeyException | NoSuchAlgorithmException e) {
            throw new RuntimeException("Utils::generateHmacSha256Base64::Unable to sign: " + e.getMessage(), e);
        }
    }

    public static String escapeXml(String input) {
        return input.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }

    public static String regexQuote(String unquotedLiteral) {
        return Pattern.quote(unquotedLiteral);
    }

    public static String substringBefore(String str, String separator) {
        if (str == null || separator == null) {
            return str;
        }
        int pos = str.indexOf(separator);
        return pos < 0 ? str : str.substring(0, pos);
    }

    public static String substringBeforeLast(String str, String separator) {
        if (str == null || separator == null) {
            return str;
        }
        int pos = str.lastIndexOf(separator);
        return pos < 0 ? str : str.substring(0, pos);
    }

    public static String substringAfter(String str, String separator) {
        if (str == null || separator == null) {
            return str;
        }
        int pos = str.indexOf(separator);
        return pos < 0 ? "" : str.substring(pos + separator.length());
    }

    public static String substringAfterLast(String str, String separator) {
        if (str == null || separator == null) {
            return str;
        }
        int pos = str.lastIndexOf(separator);
        return pos < 0 ? "" : str.substring(pos + separator.length());
    }

    public static String removeEnd(String str, String toRemove) {
        if (str == null || toRemove == null) {
            return str;
        }
        return str.endsWith(toRemove) ? str.substring(0, str.length() - toRemove.length()) : str;
    }

    public static String sanitizeHtml(String html, List<String> policyNames) {
        List<String> allowed = new ArrayList<>();
        for (String policy : policyNames) {
            List<String> tags = TEMPLATE_ALLOWED_TAGS.get(policy);
            if (tags == null) {
                throw new IllegalArgumentException("Sanitizer policy not found: " + policy);
            }
            allowed.addAll(tags);
        }
        String result = html;
        Matcher m = Pattern.compile("</?([a-zA-Z0-9]+)[^>]*>").matcher(html);
        while (m.find()) {
            if (!allowed.contains(m.group(1).toLowerCase())) {
                result = result.replace(m.group(), "");
            }
        }
        return result;
    }

    public static String stringSimplify(String value) {
        String normalized = Normalizer.normalize(value, Normalizer.Form.NFD);
        return normalized.replaceAll("\\p{M}", ""); // removes all characters in the Unicode Mark category
    }

    public static Boolean isStringSimplified(String value) {
        return Normalizer.isNormalized(value, Normalizer.Form.NFD);
    }

    // --- value-object helpers: hashCode / equals are not cryptography --------------------------

    /** Immutable pair used as a cache key. */
    public static final class Key2 {
        private final String a;
        private final String b;

        public Key2(String a, String b) {
            this.a = a;
            this.b = b;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Key2)) {
                return false;
            }
            Key2 that = (Key2) o;
            return Objects.equals(a, that.a) && Objects.equals(b, that.b);
        }

        @Override
        public int hashCode() {
            return Objects.hash(a, b); // [FP] Java hashCode, not a cryptographic hash
        }
    }

    private S31_RealworldUtilityClass() {}
}
