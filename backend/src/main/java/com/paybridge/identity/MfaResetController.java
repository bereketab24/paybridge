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

/** Re-enrolment after an MFA reset; reached from the emailed link, so it is public and rate limited. */
@RestController
@RequestMapping("/api/mfa-reset")
class MfaResetController {

    private final MfaResetService resets;

    MfaResetController(MfaResetService resets) {
        this.resets = resets;
    }

    @PostMapping("/accept")
    InvitationService.Enrolment accept(@Valid @RequestBody AcceptRequest body) {
        return resets.accept(body.token(), body.password());
    }

    @PostMapping("/confirm")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void confirm(@Valid @RequestBody ConfirmRequest body) {
        resets.confirm(body.token(), body.code());
    }

    record AcceptRequest(@NotBlank @Size(max = 64) String token, @NotBlank @Size(max = 512) String password) {
    }

    record ConfirmRequest(@NotBlank @Size(max = 64) String token, @NotBlank @Pattern(regexp = "\\d{6}") String code) {
    }
}
