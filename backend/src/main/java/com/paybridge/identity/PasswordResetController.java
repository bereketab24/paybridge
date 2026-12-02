package com.paybridge.identity;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/password-reset")
class PasswordResetController {

    private final PasswordResetService resets;

    PasswordResetController(PasswordResetService resets) {
        this.resets = resets;
    }

    /** Always 202, so the response never reveals whether the email is registered (SR-01). */
    @PostMapping("/request")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void request(@Valid @RequestBody ResetRequest body) {
        resets.request(body.email());
    }

    @PostMapping("/complete")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void complete(@Valid @RequestBody CompleteRequest body) {
        resets.complete(body.token(), body.newPassword());
    }

    record ResetRequest(@NotBlank @Email @Size(max = 254) String email) {
    }

    record CompleteRequest(@NotBlank @Size(max = 64) String token, @NotBlank @Size(max = 512) String newPassword) {
    }
}
