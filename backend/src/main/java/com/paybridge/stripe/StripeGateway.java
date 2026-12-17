package com.paybridge.stripe;

import java.io.Serial;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * Every call PayBridge makes to Stripe (test mode). Callers pass only values PayBridge decided itself;
 * nothing a customer sends ever reaches these parameters (SR-09). Tests replace this with a fake, so no
 * test needs network access or a Stripe key.
 */
public interface StripeGateway {

    /**
     * An Express connected account for a newly onboarded merchant (F1). Stripe requires a contact email at
     * creation; the first owner's address is used.
     */
    String createConnectedAccount(UUID merchantId, String merchantName, String contactEmail);

    /**
     * A link to Stripe-hosted pages where the owner enters or changes payout details: onboarding until
     * the account is set up, the Express dashboard afterwards. PayBridge never sees bank details (F7).
     */
    String payoutSetupLink(String accountId, String returnUrl);

    /** A Checkout Session for a destination charge to the merchant's connected account (F4). */
    CheckoutSession createCheckoutSession(CheckoutRequest request);

    /** A refund of a destination charge, reversing the transfer to the merchant (F6). */
    RefundResult createRefund(RefundRequest request);

    record CheckoutRequest(UUID paymentId, UUID merchantId, String destinationAccount, long amount, String currency,
                           String description, String successUrl, String cancelUrl) {
    }

    record CheckoutSession(String id, String url) {
    }

    /** {@code refundId} doubles as Stripe's idempotency key, so a retried call never refunds twice (SR-08). */
    record RefundRequest(UUID refundId, UUID merchantId, String paymentIntentId, long amount) {
    }

    /** Stripe's refund id and status: {@code succeeded}, {@code pending} or {@code failed}. */
    record RefundResult(String id, String status) {
    }

    /** Stripe could not be reached or refused the call. The caller's transaction rolls back. */
    final class StripeUnavailableException extends ResponseStatusException {

        @Serial
        private static final long serialVersionUID = 1L;

        public StripeUnavailableException(Throwable cause) {
            super(HttpStatus.BAD_GATEWAY, "The payment provider is unavailable. Try again shortly.", cause);
        }
    }
}
