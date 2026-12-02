package com.paybridge.identity;

import com.paybridge.platform.Tokens;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Argon2id password hashing (SR-01): 19 MiB memory, 2 iterations, parallelism 1, 16-byte random salt
 * per hash, 32-byte output. These are the OWASP minimum recommended parameters.
 */
@Component
class PasswordHasher {

    static final int MEMORY_KIB = 19 * 1024;
    static final int ITERATIONS = 2;
    static final int PARALLELISM = 1;

    private final Argon2PasswordEncoder encoder = new Argon2PasswordEncoder(16, 32, PARALLELISM, MEMORY_KIB, ITERATIONS);
    private final String dummyHash = encoder.encode(Tokens.newToken());

    String hash(String password) {
        return encoder.encode(password);
    }

    boolean matches(String password, String hash) {
        return encoder.matches(password, hash);
    }

    /**
     * Runs a full verification against a throwaway hash, so a login for an unknown email takes as long
     * as one for a real account and timing does not reveal which emails are registered (SR-03).
     */
    void dummyVerify(String password) {
        encoder.matches(password, dummyHash);
    }
}
