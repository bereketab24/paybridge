package com.paybridge.platform;

import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Resolves the tenant for the current unit of work (SR-06, D4).
 *
 * <p>For dashboard and API requests the tenant always comes from the authenticated principal, never
 * from the request. Work without a user, such as a verified Stripe webhook, runs inside
 * {@link #runAs(UUID, Supplier)} with the tenant taken from the verified event.
 */
public final class TenantContext {

    private static final ThreadLocal<UUID> SYSTEM_TENANT = new ThreadLocal<>();

    private TenantContext() {
    }

    public static Optional<UUID> currentTenant() {
        UUID system = SYSTEM_TENANT.get();
        if (system != null) {
            return Optional.of(system);
        }
        return CurrentPrincipal.find().map(PayBridgePrincipal::merchantId);
    }

    public static boolean isPlatformAdmin() {
        return SYSTEM_TENANT.get() == null && CurrentPrincipal.find().map(PayBridgePrincipal::isPlatformAdmin).orElse(false);
    }

    public static <T> T runAs(UUID merchantId, Supplier<T> work) {
        UUID previous = SYSTEM_TENANT.get();
        SYSTEM_TENANT.set(merchantId);
        try {
            return work.get();
        } finally {
            if (previous == null) {
                SYSTEM_TENANT.remove();
            } else {
                SYSTEM_TENANT.set(previous);
            }
        }
    }
}
