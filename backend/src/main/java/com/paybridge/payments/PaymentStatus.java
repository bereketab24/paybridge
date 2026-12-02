package com.paybridge.payments;

/**
 * Payment states in the order they can occur (SR-11). A transition is accepted only to a later state,
 * so a late or redelivered event can never move a payment backwards: an "expired" event that arrives
 * after "completed" leaves the payment paid.
 */
public enum PaymentStatus {
    OPEN,
    EXPIRED,
    PAID,
    PARTIALLY_REFUNDED,
    REFUNDED;

    public boolean canMoveTo(PaymentStatus next) {
        return next.ordinal() > ordinal();
    }
}
