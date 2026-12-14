package com.paybridge.payments;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.LongRange;
import net.jqwik.api.constraints.Size;

/** SR-08 acceptance criterion 2: no sequence of refund requests ever refunds more than was paid. */
class RefundLedgerProperties {

    @Property(tries = 2000)
    void acceptedRefundsNeverExceedTheCapturedAmount(
            @ForAll @LongRange(min = 1, max = 1_000_000) long captured,
            @ForAll @Size(max = 40) List<@LongRange(min = -1_000, max = 1_200_000) Long> requests) {
        long committed = 0;
        for (long requested : requests) {
            if (RefundLedger.allows(captured, committed, requested)) {
                committed += requested;
            }
            assertThat(committed).isBetween(0L, captured);
        }
    }

    @Property
    void theExactRemainderIsAlwaysRefundable(@ForAll @LongRange(min = 1, max = 1_000_000) long captured,
                                             @ForAll @LongRange(min = 0, max = 1_000_000) long committed) {
        long alreadyCommitted = Math.min(committed, captured - 1);
        assertThat(RefundLedger.allows(captured, alreadyCommitted, captured - alreadyCommitted)).isTrue();
        assertThat(RefundLedger.allows(captured, alreadyCommitted, captured - alreadyCommitted + 1)).isFalse();
    }
}
