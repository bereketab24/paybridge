package com.paybridge.merchants;

import com.paybridge.identity.UserAdministration;
import com.paybridge.platform.Role;
import com.paybridge.platform.StepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Merchant endpoints. {@code /api/merchant} is the caller's own merchant; {@code /api/admin/merchants}
 * is the platform admin's view, where the merchant id in the path selects a tenant to administer and
 * never grants access to its payments.
 */
@RestController
class MerchantController {

    private final MerchantService merchants;
    private final UserAdministration users;
    private final Clock clock;

    MerchantController(MerchantService merchants, UserAdministration users, Clock clock) {
        this.merchants = merchants;
        this.users = users;
        this.clock = clock;
    }

    @GetMapping("/api/merchant")
    @PreAuthorize("@access.has('VIEW_OWN_MERCHANT')")
    MerchantService.Merchant own() {
        return merchants.own();
    }

    /** F7: a link to Stripe's hosted payout pages, behind step-up. */
    @PostMapping("/api/merchant/payout-link")
    @PreAuthorize("@access.has('CHANGE_PAYOUT')")
    Map<String, String> payoutLink(HttpServletRequest request) {
        StepUp.requireFresh(request.getSession(false), clock);
        return Map.of("url", merchants.payoutSetupLink());
    }

    @PostMapping("/api/admin/merchants")
    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @ResponseStatus(HttpStatus.CREATED)
    MerchantService.Merchant onboard(@Valid @RequestBody OnboardRequest body) {
        return merchants.onboard(body.name().strip(), body.ownerEmail());
    }

    @GetMapping("/api/admin/merchants")
    @PreAuthorize("@access.has('VIEW_MERCHANT_SUMMARIES')")
    List<MerchantService.Merchant> list() {
        return merchants.list();
    }

    @PostMapping("/api/admin/merchants/{id}/suspend")
    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void suspend(@PathVariable UUID id) {
        merchants.suspend(id);
    }

    @PostMapping("/api/admin/merchants/{id}/reactivate")
    @PreAuthorize("@access.has('ONBOARD_MERCHANTS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void reactivate(@PathVariable UUID id) {
        merchants.reactivate(id);
    }

    @GetMapping("/api/admin/merchants/{id}/owners")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_OWNERS')")
    List<UserAdministration.UserSummary> owners(@PathVariable UUID id) {
        merchants.find(id);
        return users.usersOf(id, EnumSet.of(Role.MERCHANT_OWNER));
    }

    @PostMapping("/api/admin/merchants/{id}/owners/invitations")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_OWNERS')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void inviteOwner(@PathVariable UUID id, @Valid @RequestBody OwnerInviteRequest body) {
        merchants.find(id);
        users.invite(id, body.email(), Role.MERCHANT_OWNER);
    }

    @DeleteMapping("/api/admin/merchants/{id}/owners/{userId}")
    @PreAuthorize("@access.has('MANAGE_MERCHANT_OWNERS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void removeOwner(@PathVariable UUID id, @PathVariable UUID userId) {
        merchants.find(id);
        users.remove(id, userId, EnumSet.of(Role.MERCHANT_OWNER));
    }

    @PostMapping("/api/admin/merchants/{id}/owners/{userId}/mfa-reset")
    @PreAuthorize("@access.has('RESET_OWNER_MFA')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void resetOwnerMfa(@PathVariable UUID id, @PathVariable UUID userId) {
        merchants.find(id);
        users.resetMfa(id, userId, EnumSet.of(Role.MERCHANT_OWNER));
    }

    record OnboardRequest(@NotBlank @Size(min = 2, max = 120) String name,
                          @NotBlank @Email @Size(max = 254) String ownerEmail) {
    }

    record OwnerInviteRequest(@NotBlank @Email @Size(max = 254) String email) {
    }
}
