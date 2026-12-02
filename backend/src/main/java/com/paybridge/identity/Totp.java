package com.paybridge.identity;

import com.paybridge.platform.Tokens;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Time-based one-time passwords, RFC 6238 (SR-02): HMAC-SHA1, 6 digits, 30-second steps, one step of
 * clock drift either side. Verified against the RFC's published test vectors in {@code TotpTest}.
 *
 * <p>{@link #verify} only accepts a step later than the last one used, so a code can never be replayed.
 */
final class Totp {

    static final int DIGITS = 6;
    static final int PERIOD_SECONDS = 30;
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {
    }

    /** 160 random bits, the key length RFC 4226 recommends for HMAC-SHA1. */
    static String newSecret() {
        byte[] key = new byte[20];
        RANDOM.nextBytes(key);
        return Base32.encode(key);
    }

    /** @return the matched time step, or -1 when the code is wrong, expired or already used */
    static long verify(String base32Secret, String code, long epochSeconds, long lastUsedStep) {
        if (code == null || !code.matches("\\d{" + DIGITS + "}")) {
            return -1;
        }
        byte[] key = Base32.decode(base32Secret);
        long current = epochSeconds / PERIOD_SECONDS;
        long matched = -1;
        for (long step = current - 1; step <= current + 1; step++) {
            // Every candidate is computed and compared, so timing does not reveal which step matched.
            if (step > lastUsedStep && Tokens.constantTimeEquals(code(key, step, DIGITS), code)) {
                matched = step;
            }
        }
        return matched;
    }

    static String code(byte[] key, long step, int digits) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24) | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8) | (hash[offset + 3] & 0xFF);
            int modulus = (int) Math.pow(10, digits);
            return String.format("%0" + digits + "d", binary % modulus);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 unavailable", e);
        }
    }

    static String otpauthUri(String base32Secret, String email) {
        String label = URLEncoder.encode("PayBridge:" + email, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + label + "?secret=" + base32Secret
            + "&issuer=PayBridge&algorithm=SHA1&digits=" + DIGITS + "&period=" + PERIOD_SECONDS;
    }
}
