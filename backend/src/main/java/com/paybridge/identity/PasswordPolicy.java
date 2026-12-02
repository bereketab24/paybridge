package com.paybridge.identity;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Serial;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Password rules from NIST SP 800-63B (SR-01): 12 to 128 characters, not one of the 10,000 most common
 * passwords, and no composition rules.
 */
@Component
class PasswordPolicy {

    static final int MIN_LENGTH = 12;
    static final int MAX_LENGTH = 128;

    private final Set<String> common;

    PasswordPolicy() {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new ClassPathResource("security/common-passwords.txt").getInputStream(), StandardCharsets.UTF_8))) {
            this.common = reader.lines().map(line -> line.trim().toLowerCase(Locale.ROOT))
                .filter(line -> !line.isEmpty()).collect(Collectors.toUnmodifiableSet());
        } catch (IOException e) {
            throw new UncheckedIOException("Common password list missing", e);
        }
    }

    void validate(String password) {
        if (password == null) {
            throw new PasswordRejectedException();
        }
        int length = password.codePointCount(0, password.length());
        if (length < MIN_LENGTH || length > MAX_LENGTH || common.contains(password.toLowerCase(Locale.ROOT))) {
            throw new PasswordRejectedException();
        }
    }

    static final class PasswordRejectedException extends ResponseStatusException {

        @Serial
        private static final long serialVersionUID = 1L;

        PasswordRejectedException() {
            super(HttpStatus.BAD_REQUEST, "Password must be 12 to 128 characters and not a commonly used password");
        }
    }
}
