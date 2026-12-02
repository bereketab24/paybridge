package com.paybridge.payments;

import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The platform admin's payments view: per-merchant counts and totals only (SR-06). Admins have no
 * row-level security policy on payments; the aggregates come from a definer function that itself
 * refuses to run outside a platform-admin transaction.
 */
@RestController
class PaymentSummaryController {

    private final JdbcClient jdbc;

    PaymentSummaryController(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/api/admin/merchants/summary")
    @PreAuthorize("@access.has('VIEW_MERCHANT_SUMMARIES')")
    @Transactional(readOnly = true)
    public List<Summary> summaries() {
        return jdbc.sql("SELECT * FROM merchant_payment_summaries()")
            .query((rs, row) -> new Summary(rs.getObject("merchant_id", UUID.class), rs.getString("merchant_name"),
                rs.getString("currency"), rs.getLong("payments"), rs.getLong("paid_payments"), rs.getLong("paid_amount")))
            .list();
    }

    public record Summary(UUID merchantId, String merchantName, String currency, long payments, long paidPayments,
                          long paidAmount) {
    }
}
