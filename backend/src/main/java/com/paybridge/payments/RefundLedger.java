package com.paybridge.payments;

/**
 * The one rule that keeps refunds honest (SR-08): pending, in-flight and completed refunds together
 * never exceed what the customer paid. Callers apply it while holding the payment's row lock, so no
 * concurrent request can slip between the check and the insert.
 */
final class RefundLedger {

    private RefundLedger() {
    }

    /**
     * @param captured  what the customer paid, in minor units
     * @param committed the sum of refunds that are pending approval, processing or succeeded
     * @param requested the new refund
     */
    static boolean allows(long captured, long committed, long requested) {
        return requested > 0 && committed >= 0 && committed <= captured && requested <= captured - committed;
    }
}
