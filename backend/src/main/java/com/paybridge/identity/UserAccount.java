package com.paybridge.identity;

import com.paybridge.platform.Role;
import java.util.UUID;

/** A dashboard user. {@code totpSecret} is AES-GCM ciphertext; it is never decrypted outside identity. */
record UserAccount(
    UUID id,
    String email,
    String passwordHash,
    String totpSecret,
    long lastTotpStep,
    Role role,
    UUID merchantId,
    boolean active,
    boolean locked) {
}
