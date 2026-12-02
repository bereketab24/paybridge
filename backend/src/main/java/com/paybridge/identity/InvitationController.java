package com.paybridge.identity;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Invitation acceptance and TOTP enrolment. Tokens arrive in the body, never in a URL (SR-02). */
@RestController
@RequestMapping("/api/invitations")
class InvitationController {

    private final InvitationService invitations;

    InvitationController(InvitationService invitations) {
        this.invitations = invitations;
    }

    @PostMapping("/accept")
    InvitationService.Enrolment accept(@Valid @RequestBody AcceptRequest body) {
        return invitations.accept(body.token(), body.password());
    }

    @PostMapping("/confirm")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void confirm(@Valid @RequestBody ConfirmRequest body) {
        invitations.confirm(body.token(), body.code());
    }

    record AcceptRequest(@NotBlank @Size(max = 64) String token, @NotBlank @Size(max = 512) String password) {
    }

    record ConfirmRequest(@NotBlank @Size(max = 64) String token, @NotBlank @Pattern(regexp = "\\d{6}") String code) {
    }
}
