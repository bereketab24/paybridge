package com.paybridge.platform;

/** Masks personal data before it reaches logs or listings (SR-16, SR-20). */
public final class Masking {

    private Masking() {
    }

    /** {@code jane@example.com} becomes {@code j***@example.com}. */
    public static String email(String email) {
        if (email == null) {
            return "none";
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at);
    }
}
