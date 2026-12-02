package com.paybridge.identity;

/** Names of the session attributes identity writes. Values are never secrets. */
final class SessionAttributes {

    static final String PENDING_MFA_USER = "paybridge.pendingMfaUser";
    static final String PENDING_MFA_AT = "paybridge.pendingMfaAt";
    static final String AUTHENTICATED_AT = "paybridge.authenticatedAt";

    private SessionAttributes() {
    }
}
