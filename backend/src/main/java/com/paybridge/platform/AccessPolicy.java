package com.paybridge.platform;

import org.springframework.stereotype.Component;

/**
 * The single policy component behind every {@code @PreAuthorize} rule (SR-05):
 * {@code @PreAuthorize("@access.has('MANAGE_API_KEYS')")}. Referenced by bean name from SpEL, so
 * modules depend on the rule, not on this class.
 */
@Component("access")
public class AccessPolicy {

    public boolean has(String permission) {
        Permission required = Permission.valueOf(permission);
        return CurrentPrincipal.find().map(principal -> required.allows(principal.role())).orElse(false);
    }
}
