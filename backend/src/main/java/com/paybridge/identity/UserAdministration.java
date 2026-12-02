package com.paybridge.identity;

import com.paybridge.audit.AuditLog;
import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.Masking;
import com.paybridge.platform.NotFoundException;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.Role;
import com.paybridge.platform.SecurityEvents;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * User and access management (F2) for one merchant at a time. Owners call it for their own merchant,
 * whose id always comes from their principal; platform admins call it for a merchant's owners.
 *
 * <p>The users table sits outside row-level security (login happens before a tenant is known), so
 * every statement here is scoped by merchant explicitly, and a user of another merchant is reported as
 * not found (SR-06).
 */
@Service
public class UserAdministration {

    private static final Set<Role> MERCHANT_ROLES = EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR);

    private final UserRepository users;
    private final InvitationService invitations;
    private final SessionRevoker sessions;
    private final MfaResetService mfaResets;
    private final AuditLog audit;
    private final SecurityEvents events;

    UserAdministration(UserRepository users, InvitationService invitations, SessionRevoker sessions,
                       MfaResetService mfaResets, AuditLog audit, SecurityEvents events) {
        this.users = users;
        this.invitations = invitations;
        this.sessions = sessions;
        this.mfaResets = mfaResets;
        this.audit = audit;
        this.events = events;
    }

    @Transactional(readOnly = true)
    public List<UserSummary> usersOf(UUID merchantId, Set<Role> roles) {
        return users.findByMerchant(merchantId).stream()
            .filter(user -> roles.contains(user.role()))
            .map(user -> new UserSummary(user.id(), user.email(), user.role(), user.active(), user.locked()))
            .toList();
    }

    @Transactional
    public void invite(UUID merchantId, String email, Role role) {
        requireMerchantRole(role);
        invitations.invite(email, role, merchantId, actor().subjectId());
        audit.record("user_invited", "invitation", Masking.email(email), Map.of("role", role, "merchant", merchantId));
    }

    @Transactional
    public void changeRole(UUID merchantId, UUID userId, Role newRole) {
        requireMerchantRole(newRole);
        int owners = users.lockActiveOwners(merchantId);
        UserAccount target = findInMerchant(merchantId, userId);
        requireNotSelf(target);
        if (target.role() == newRole) {
            return;
        }
        if (target.role() == Role.MERCHANT_OWNER && target.active() && owners <= 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A merchant must keep at least one owner");
        }
        users.updateRole(target.id(), newRole);
        // The role is held in the session, so every session of the user ends and the next login gets the new role.
        sessions.revokeAll(target.id());
        audit.record("role_changed", "user", target.id(), Map.of("from", target.role(), "to", newRole));
    }

    @Transactional
    public void remove(UUID merchantId, UUID userId, Set<Role> removableRoles) {
        int owners = users.lockActiveOwners(merchantId);
        UserAccount target = findInMerchant(merchantId, userId);
        requireNotSelf(target);
        if (!removableRoles.contains(target.role())) {
            throw new AccessDeniedException("Role not removable by caller");
        }
        if (target.role() == Role.MERCHANT_OWNER && target.active() && owners <= 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A merchant must keep at least one owner");
        }
        users.disable(target.id());
        sessions.revokeAll(target.id());
        audit.record("user_removed", "user", target.id(), Map.of("role", target.role()));
    }

    /** Admins reset owners; owners reset operators and auditors (SR-02). */
    @Transactional
    public void resetMfa(UUID merchantId, UUID userId, Set<Role> resettableRoles) {
        UserAccount target = findInMerchant(merchantId, userId);
        requireNotSelf(target);
        if (!resettableRoles.contains(target.role())) {
            throw new AccessDeniedException("Role not resettable by caller");
        }
        mfaResets.start(target, actor().subjectId());
        audit.record("mfa_reset", "user", target.id(), Map.of("role", target.role()));
    }

    /** Ends every session of a merchant's users, for example when the merchant is suspended. */
    @Transactional(readOnly = true)
    public void endSessionsOfMerchant(UUID merchantId) {
        users.findByMerchant(merchantId).forEach(user -> sessions.revokeAll(user.id()));
    }

    private UserAccount findInMerchant(UUID merchantId, UUID userId) {
        return users.lockInMerchant(userId, merchantId).orElseThrow(() -> {
            events.failure("object_not_found", Map.of("type", "user", "id", userId));
            return new NotFoundException();
        });
    }

    private void requireNotSelf(UserAccount target) {
        if (target.id().equals(actor().subjectId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot change your own account here");
        }
    }

    private static void requireMerchantRole(Role role) {
        if (!MERCHANT_ROLES.contains(role)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Role must be an owner, operator or auditor");
        }
    }

    private static PayBridgePrincipal actor() {
        return CurrentPrincipal.require();
    }

    public record UserSummary(UUID id, String email, Role role, boolean active, boolean locked) {
    }
}
