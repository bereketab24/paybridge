package com.paybridge.identity;

import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.Role;
import com.paybridge.platform.StepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * An owner's management of their own merchant's users (F2). The merchant is always the caller's own,
 * taken from the principal; a user id from another merchant is not found.
 */
@RestController
@RequestMapping("/api/users")
class UserManagementController {

    private final UserAdministration administration;
    private final Clock clock;

    UserManagementController(UserAdministration administration, Clock clock) {
        this.administration = administration;
        this.clock = clock;
    }

    @GetMapping
    @PreAuthorize("@access.has('MANAGE_MERCHANT_USERS')")
    List<UserAdministration.UserSummary> list() {
        return administration.usersOf(merchant(), EnumSet.allOf(Role.class));
    }

    @PostMapping("/invitations")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_USERS')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void invite(@Valid @RequestBody InviteRequest body) {
        administration.invite(merchant(), body.email(), body.role());
    }

    /** Role changes need a fresh step-up code (SR-13). */
    @PutMapping("/{id}/role")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_USERS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void changeRole(@PathVariable UUID id, @Valid @RequestBody RoleRequest body, HttpServletRequest request) {
        // getSession(false): asking for the session must never create one (API clients have none).
        StepUp.requireFresh(request.getSession(false), clock);
        administration.changeRole(merchant(), id, body.role());
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_USERS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@PathVariable UUID id) {
        administration.remove(merchant(), id, EnumSet.of(Role.MERCHANT_OWNER, Role.MERCHANT_OPERATOR, Role.AUDITOR));
    }

    @PostMapping("/{id}/mfa-reset")
    @PreAuthorize("@access.has('RESET_MERCHANT_USER_MFA')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void resetMfa(@PathVariable UUID id) {
        administration.resetMfa(merchant(), id, EnumSet.of(Role.MERCHANT_OPERATOR, Role.AUDITOR));
    }

    private static UUID merchant() {
        return CurrentPrincipal.require().merchantId();
    }

    record InviteRequest(@NotBlank @Email @Size(max = 254) String email, @NotNull Role role) {
    }

    record RoleRequest(@NotNull Role role) {
    }
}
