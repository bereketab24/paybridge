package com.paybridge.platform;

/** Roles from the permission matrix in the security requirements specification. */
public enum Role {
    PLATFORM_ADMIN,
    MERCHANT_OWNER,
    MERCHANT_OPERATOR,
    AUDITOR,
    /** A merchant backend authenticated by API key; operator-level permissions only. */
    API_CLIENT;

    public String authority() {
        return "ROLE_" + name();
    }
}
