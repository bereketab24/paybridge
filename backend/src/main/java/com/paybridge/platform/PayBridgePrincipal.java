package com.paybridge.platform;

import java.io.Serial;
import java.io.Serializable;
import java.security.Principal;
import java.util.Objects;
import java.util.UUID;

/**
 * The authenticated caller. Stored in the server-side session, so it must stay small and serializable.
 *
 * @param subjectId  user id for dashboard users, API key id for API clients
 * @param merchantId the caller's tenant; {@code null} only for platform admins
 * @param role       the caller's single role
 * @param label      email for users, key prefix for API clients; never a secret
 */
public record PayBridgePrincipal(UUID subjectId, UUID merchantId, Role role, String label)
        implements Principal, Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    public PayBridgePrincipal {
        Objects.requireNonNull(subjectId, "subjectId");
        Objects.requireNonNull(role, "role");
        if ((role == Role.PLATFORM_ADMIN) != (merchantId == null)) {
            throw new IllegalArgumentException("Only platform admins have no merchant");
        }
    }

    /** Spring Session indexes sessions by this name, which lets every session of a user be revoked. */
    @Override
    public String getName() {
        return subjectId.toString();
    }

    public boolean isPlatformAdmin() {
        return role == Role.PLATFORM_ADMIN;
    }
}
