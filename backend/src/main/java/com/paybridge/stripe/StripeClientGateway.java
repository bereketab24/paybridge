package com.paybridge.stripe;

import com.stripe.StripeClient;
import com.stripe.exception.StripeException;
import com.stripe.model.Account;
import com.stripe.model.Refund;
import com.stripe.model.checkout.Session;
import com.stripe.net.RequestOptions;
import com.stripe.param.AccountCreateParams;
import com.stripe.param.AccountLinkCreateParams;
import com.stripe.param.RefundCreateParams;
import com.stripe.param.checkout.SessionCreateParams;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** The real gateway, using the official stripe-java client with the platform's test-mode secret key (A1). */
@Component
class StripeClientGateway implements StripeGateway {

    /** Unpaid Checkout Sessions expire after an hour, so stale links cannot be paid later. */
    private static final Duration SESSION_LIFETIME = Duration.ofHours(1);

    private static final Logger LOG = LoggerFactory.getLogger(StripeClientGateway.class);

    private final StripeClient stripe;

    StripeClientGateway(@Value("${paybridge.stripe.secret-key}") String secretKey) {
        this.stripe = new StripeClient(secretKey);
    }

    @Override
    public String createConnectedAccount(UUID merchantId, String merchantName, String contactEmail) {
        AccountCreateParams params = AccountCreateParams.builder()
            .setEmail(contactEmail)
            // Express-style control: Stripe hosts onboarding and the payout dashboard, the platform pays
            // fees and carries losses. Configured through controller, which replaces the deprecated type.
            .setController(AccountCreateParams.Controller.builder()
                .setStripeDashboard(AccountCreateParams.Controller.StripeDashboard.builder()
                    .setType(AccountCreateParams.Controller.StripeDashboard.Type.EXPRESS).build())
                .setFees(AccountCreateParams.Controller.Fees.builder()
                    .setPayer(AccountCreateParams.Controller.Fees.Payer.APPLICATION).build())
                .setLosses(AccountCreateParams.Controller.Losses.builder()
                    .setPayments(AccountCreateParams.Controller.Losses.Payments.APPLICATION).build())
                .build())
            .setCapabilities(AccountCreateParams.Capabilities.builder()
                .setTransfers(AccountCreateParams.Capabilities.Transfers.builder().setRequested(true).build())
                .build())
            .setBusinessProfile(AccountCreateParams.BusinessProfile.builder().setName(merchantName).build())
            .putMetadata("merchant_id", merchantId.toString())
            .build();
        return call(() -> stripe.v1().accounts().create(params, idempotent("account-" + merchantId)).getId());
    }

    @Override
    public String payoutSetupLink(String accountId, String returnUrl) {
        return call(() -> {
            Account account = stripe.v1().accounts().retrieve(accountId);
            if (Boolean.TRUE.equals(account.getDetailsSubmitted())) {
                return stripe.v1().accounts().loginLinks().create(accountId).getUrl();
            }
            return stripe.v1().accountLinks().create(AccountLinkCreateParams.builder()
                .setAccount(accountId)
                .setType(AccountLinkCreateParams.Type.ACCOUNT_ONBOARDING)
                .setReturnUrl(returnUrl)
                .setRefreshUrl(returnUrl)
                .build()).getUrl();
        });
    }

    @Override
    public CheckoutSession createCheckoutSession(CheckoutRequest request) {
        String merchant = request.merchantId().toString();
        String payment = request.paymentId().toString();
        SessionCreateParams params = SessionCreateParams.builder()
            .setMode(SessionCreateParams.Mode.PAYMENT)
            .setClientReferenceId(payment)
            .setSuccessUrl(request.successUrl())
            .setCancelUrl(request.cancelUrl())
            .setExpiresAt(Instant.now().plus(SESSION_LIFETIME).getEpochSecond())
            .addLineItem(SessionCreateParams.LineItem.builder()
                .setQuantity(1L)
                .setPriceData(SessionCreateParams.LineItem.PriceData.builder()
                    .setCurrency(request.currency())
                    .setUnitAmount(request.amount())
                    .setProductData(SessionCreateParams.LineItem.PriceData.ProductData.builder()
                        .setName(request.description())
                        .build())
                    .build())
                .build())
            .setPaymentIntentData(SessionCreateParams.PaymentIntentData.builder()
                .setTransferData(SessionCreateParams.PaymentIntentData.TransferData.builder()
                    .setDestination(request.destinationAccount())
                    .build())
                .putMetadata("merchant_id", merchant)
                .putMetadata("payment_id", payment)
                .build())
            .putMetadata("merchant_id", merchant)
            .putMetadata("payment_id", payment)
            .build();
        Session session = call(() -> stripe.v1().checkout().sessions().create(params, idempotent("checkout-" + payment)));
        return new CheckoutSession(session.getId(), session.getUrl());
    }

    @Override
    public RefundResult createRefund(RefundRequest request) {
        RefundCreateParams params = RefundCreateParams.builder()
            .setPaymentIntent(request.paymentIntentId())
            .setAmount(request.amount())
            .setReverseTransfer(true)
            .putMetadata("merchant_id", request.merchantId().toString())
            .putMetadata("refund_id", request.refundId().toString())
            .build();
        Refund refund = call(() -> stripe.v1().refunds().create(params, idempotent("refund-" + request.refundId())));
        return new RefundResult(refund.getId(), refund.getStatus());
    }

    private static RequestOptions idempotent(String key) {
        return RequestOptions.builder().setIdempotencyKey(key).build();
    }

    private static <T> T call(StripeCall<T> call) {
        try {
            return call.run();
        } catch (StripeException e) {
            // Stripe's own explanation, never the request or the key: needed to diagnose refusals such as a
            // missing Connect setting, which the client only sees as a generic 502.
            LOG.warn("Stripe call failed: status={} code={} requestId={} message={}", e.getStatusCode(), e.getCode(),
                e.getRequestId(), e.getMessage());
            throw new StripeUnavailableException(e);
        }
    }

    @FunctionalInterface
    private interface StripeCall<T> {
        T run() throws StripeException;
    }
}
