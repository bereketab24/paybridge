package com.paybridge.platform;

import java.util.Optional;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/** Reads the authenticated {@link PayBridgePrincipal} from the security context. */
public final class CurrentPrincipal {

    private CurrentPrincipal() {
    }

    public static Optional<PayBridgePrincipal> find() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof PayBridgePrincipal principal) {
            return Optional.of(principal);
        }
        return Optional.empty();
    }

    public static PayBridgePrincipal require() {
        return find().orElseThrow(() -> new IllegalStateException("No authenticated PayBridge principal"));
    }
}
