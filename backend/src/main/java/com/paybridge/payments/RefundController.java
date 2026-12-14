package com.paybridge.payments;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** Refunds (F6). Every refund request must carry an Idempotency-Key header (SR-08); without it: 400. */
@RestController
class RefundController {

    private final RefundService refunds;

    RefundController(RefundService refunds) {
        this.refunds = refunds;
    }

    /** 201 for a new refund, 200 with the original refund when the key was seen before. */
    @PostMapping("/api/payments/{paymentId}/refunds")
    @PreAuthorize("@access.has('REQUEST_REFUND')")
    ResponseEntity<RefundService.Refund> request(@PathVariable UUID paymentId,
                                                 @RequestHeader("Idempotency-Key") @Pattern(regexp = "[A-Za-z0-9_-]{8,100}") String key,
                                                 @Valid @RequestBody RefundRequest body) {
        RefundService.Requested result = refunds.request(paymentId, body.amount(), key);
        return ResponseEntity.status(result.created() ? HttpStatus.CREATED : HttpStatus.OK)
            .header("Idempotent-Replayed", String.valueOf(!result.created()))
            .body(result.refund());
    }

    @GetMapping("/api/refunds")
    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    List<RefundService.Refund> list() {
        return refunds.list();
    }

    @PostMapping("/api/refunds/{id}/approve")
    @PreAuthorize("@access.has('APPROVE_REFUND')")
    RefundService.Refund approve(@PathVariable UUID id) {
        return refunds.approve(id);
    }

    @PostMapping("/api/refunds/{id}/reject")
    @PreAuthorize("@access.has('APPROVE_REFUND')")
    RefundService.Refund reject(@PathVariable UUID id) {
        return refunds.reject(id);
    }

    record RefundRequest(@NotNull @Positive Long amount) {
    }
}
