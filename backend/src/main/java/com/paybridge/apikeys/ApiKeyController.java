package com.paybridge.apikeys;

import com.paybridge.platform.StepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** API key management for owners (F3). Creating or rotating a key needs a fresh step-up (SR-13). */
@RestController
@RequestMapping("/api/api-keys")
class ApiKeyController {

    private final ApiKeyService keys;
    private final Clock clock;

    ApiKeyController(ApiKeyService keys, Clock clock) {
        this.keys = keys;
        this.clock = clock;
    }

    @GetMapping
    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    List<ApiKeyService.ApiKey> list() {
        return keys.list();
    }

    @PostMapping
    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    ResponseEntity<ApiKeyService.CreatedKey> create(@Valid @RequestBody CreateRequest body, HttpServletRequest request) {
        // getSession(false): asking for the session must never create one (API clients have none).
        StepUp.requireFresh(request.getSession(false), clock);
        return oneTimeSecret(keys.create(body.label().strip()));
    }

    @PostMapping("/{id}/rotate")
    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    ResponseEntity<ApiKeyService.CreatedKey> rotate(@PathVariable UUID id, HttpServletRequest request) {
        // getSession(false): asking for the session must never create one (API clients have none).
        StepUp.requireFresh(request.getSession(false), clock);
        return oneTimeSecret(keys.rotate(id));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("@access.has('MANAGE_API_KEYS')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void revoke(@PathVariable UUID id) {
        keys.revoke(id);
    }

    /** The key appears in this one response; no cache may keep it. */
    private static ResponseEntity<ApiKeyService.CreatedKey> oneTimeSecret(ApiKeyService.CreatedKey created) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore()).body(created);
    }

    record CreateRequest(@NotBlank @Size(max = 80) String label) {
    }
}
