package com.paybridge.platform;

import static com.paybridge.platform.Role.API_CLIENT;
import static com.paybridge.platform.Role.AUDITOR;
import static com.paybridge.platform.Role.MERCHANT_OPERATOR;
import static com.paybridge.platform.Role.MERCHANT_OWNER;
import static com.paybridge.platform.Role.PLATFORM_ADMIN;

import java.util.EnumSet;
import java.util.Set;

/**
 * The permission matrix from the security requirements (SR-05), in one place. Each operation lists
 * the roles that may attempt it; a role missing from the list is denied before any code runs.
 *
 * <p>Conditions inside a cell ("own merchant", "owners only", "not own request") are applied by the
 * owning service after this coarse check, and tenant scoping is enforced again by row-level security.
 */
public enum Permission {

    /** F1: onboard, suspend and reactivate merchants. */
    ONBOARD_MERCHANTS(PLATFORM_ADMIN),
    /** F2: invite, re-role and remove the users of the caller's own merchant. */
    MANAGE_MERCHANT_USERS(MERCHANT_OWNER),
    /** F2: invite and remove a merchant's owners ("owners only" in the admin column). */
    MANAGE_MERCHANT_OWNERS(PLATFORM_ADMIN),
    /** F2: reset the MFA of operators and auditors of the caller's own merchant. */
    RESET_MERCHANT_USER_MFA(MERCHANT_OWNER),
    /** F2: reset an owner's MFA. */
    RESET_OWNER_MFA(PLATFORM_ADMIN),
    /** F3. */
    MANAGE_API_KEYS(MERCHANT_OWNER),
    /** F4. */
    CREATE_PAYMENT(MERCHANT_OWNER, MERCHANT_OPERATOR, API_CLIENT),
    /** F6. */
    REQUEST_REFUND(MERCHANT_OWNER, MERCHANT_OPERATOR, API_CLIENT),
    /** F6: above-threshold refunds, never the approver's own request. */
    APPROVE_REFUND(MERCHANT_OWNER),
    /** F7, with step-up. */
    CHANGE_PAYOUT(MERCHANT_OWNER),
    /** F8: a merchant's own transactions. Admins see merchant summaries instead. */
    VIEW_TRANSACTIONS(MERCHANT_OWNER, MERCHANT_OPERATOR, AUDITOR, API_CLIENT),
    /** F8: merchant summaries across the platform, never individual payments. */
    VIEW_MERCHANT_SUMMARIES(PLATFORM_ADMIN),
    /** F8. */
    EXPORT_TRANSACTIONS(MERCHANT_OWNER, AUDITOR),
    /** F8: admins see platform events, owners and auditors their merchant's events. */
    VIEW_AUDIT_LOG(PLATFORM_ADMIN, MERCHANT_OWNER, AUDITOR),
    /** The caller's own merchant profile. */
    VIEW_OWN_MERCHANT(MERCHANT_OWNER, MERCHANT_OPERATOR, AUDITOR, API_CLIENT);

    private final Set<Role> roles;

    Permission(Role first, Role... rest) {
        this.roles = EnumSet.of(first, rest);
    }

    public boolean allows(Role role) {
        return roles.contains(role);
    }

    public Set<Role> roles() {
        return EnumSet.copyOf(roles);
    }
}
