package com.paybridge.support;

import com.paybridge.stripe.StripeGateway;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

/** Stands in for Stripe in tests: returns realistic ids and records every request it receives. */
public final class FakeStripeGateway implements StripeGateway {

    private final List<CheckoutRequest> checkouts = new CopyOnWriteArrayList<>();
    private final List<RefundRequest> refunds = new CopyOnWriteArrayList<>();
    private volatile boolean failing;
    private volatile String refundStatus = "succeeded";

    @Override
    public String createConnectedAccount(UUID merchantId, String merchantName, String contactEmail) {
        failIfAsked();
        return "acct_fake" + random(12);
    }

    @Override
    public String payoutSetupLink(String accountId, String returnUrl) {
        failIfAsked();
        return "https://connect.stripe.test/setup/" + accountId;
    }

    @Override
    public CheckoutSession createCheckoutSession(CheckoutRequest request) {
        failIfAsked();
        checkouts.add(request);
        String id = "cs_test_fake" + random(16);
        return new CheckoutSession(id, "https://checkout.stripe.test/c/pay/" + id);
    }

    @Override
    public RefundResult createRefund(RefundRequest request) {
        failIfAsked();
        refunds.add(request);
        return new RefundResult("re_fake" + random(16), refundStatus);
    }

    /** The status Stripe reports for new refunds: succeeded (default) or pending. */
    public void setRefundStatus(String status) {
        this.refundStatus = status;
    }

    public CheckoutRequest lastCheckout() {
        return checkouts.get(checkouts.size() - 1);
    }

    public List<RefundRequest> refunds() {
        return List.copyOf(refunds);
    }

    /** Makes every call fail as if Stripe were down, until reset. */
    public void setFailing(boolean failing) {
        this.failing = failing;
    }

    private void failIfAsked() {
        if (failing) {
            throw new StripeUnavailableException(new IllegalStateException("Stripe is down (test)"));
        }
    }

    private static String random(int length) {
        return UUID.randomUUID().toString().replace("-", "").substring(0, length);
    }
}
