package com.paybridge.payments;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Payments for merchant users and API clients (F4, F8). */
@RestController
@RequestMapping("/api/payments")
class PaymentController {

    private final PaymentService payments;

    PaymentController(PaymentService payments) {
        this.payments = payments;
    }

    /**
     * Creates the payment and its Stripe Checkout Session; the response carries the hosted checkout URL
     * to send the customer to. Amounts are integers in minor units (1999 = 19.99).
     */
    @PostMapping
    @PreAuthorize("@access.has('CREATE_PAYMENT')")
    @ResponseStatus(HttpStatus.CREATED)
    PaymentService.Payment create(@Valid @RequestBody CreatePaymentRequest body) {
        return payments.create(body.amount(), body.currency(), body.description().strip());
    }

    @GetMapping
    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    List<PaymentService.Payment> list(@RequestParam(name = "status", required = false) PaymentStatus status) {
        return payments.list(status);
    }

    @GetMapping("/{id}")
    @PreAuthorize("@access.has('VIEW_TRANSACTIONS')")
    PaymentService.Payment get(@PathVariable UUID id) {
        return payments.get(id);
    }

    @GetMapping("/export")
    @PreAuthorize("@access.has('EXPORT_TRANSACTIONS')")
    ResponseEntity<byte[]> export() {
        byte[] csv = CsvExport.payments(payments.exportRows()).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
            .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
            .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename("payments.csv").build().toString())
            .body(csv);
    }

    /** No control characters in descriptions: they reach Stripe's page, the dashboard and CSV exports. */
    record CreatePaymentRequest(@NotNull @Positive Long amount,
                                @NotBlank @Pattern(regexp = "(?i)pln|eur|usd") String currency,
                                @NotBlank @Pattern(regexp = "[^\\p{Cntrl}]{1,200}") String description) {
    }
}
