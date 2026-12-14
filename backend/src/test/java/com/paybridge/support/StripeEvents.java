package com.paybridge.support;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Builds Stripe event payloads and signs them the way Stripe does (v1 scheme: HMAC-SHA256 of "t.payload"). */
public final class StripeEvents {

    public static final String PLATFORM_SECRET = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    public static final String CONNECT_SECRET = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private StripeEvents() {
    }

    public static String signature(String payload, String secret, long timestamp) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal((timestamp + "." + payload).getBytes(StandardCharsets.UTF_8));
            return "t=" + timestamp + ",v1=" + HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String signatureNow(String payload, String secret) {
        return signature(payload, secret, Instant.now().getEpochSecond());
    }

    public static String newEventId() {
        return "evt_test" + UUID.randomUUID().toString().replace("-", "").substring(0, 20);
    }

    public static String checkoutSession(String eventId, String type, String sessionId, long amount, String currency,
                                         String paymentStatus, UUID merchantId, UUID paymentId) {
        return """
            {"id":"%s","object":"event","api_version":"%s","created":%d,"type":"%s","livemode":false,
             "data":{"object":{"id":"%s","object":"checkout.session","amount_total":%d,"currency":"%s",
               "payment_status":"%s","payment_intent":"pi_test_%s","client_reference_id":"%s",
               "metadata":{"merchant_id":"%s","payment_id":"%s"}}}}
            """.formatted(eventId, com.stripe.Stripe.API_VERSION, Instant.now().getEpochSecond(), type, sessionId,
            amount, currency, paymentStatus, paymentId.toString().substring(0, 8), paymentId, merchantId, paymentId);
    }

    public static String accountUpdated(String eventId, String accountId, String last4) {
        return """
            {"id":"%s","object":"event","api_version":"%s","created":%d,"type":"account.updated","livemode":false,
             "account":"%s",
             "data":{"object":{"id":"%s","object":"account","details_submitted":true,
               "external_accounts":{"object":"list","has_more":false,"url":"/v1/accounts/%s/external_accounts",
                 "data":[{"id":"ba_test_1","object":"bank_account","account":"%s","currency":"eur","country":"PL",
                          "last4":"%s","default_for_currency":true,"status":"new"}]}}}}
            """.formatted(eventId, com.stripe.Stripe.API_VERSION, Instant.now().getEpochSecond(), accountId, accountId,
            accountId, accountId, last4);
    }

    public static String refundUpdated(String eventId, UUID merchantId, UUID refundId, String status) {
        return """
            {"id":"%s","object":"event","api_version":"%s","created":%d,"type":"refund.updated","livemode":false,
             "data":{"object":{"id":"re_test_%s","object":"refund","amount":2000,"currency":"eur","status":"%s",
               "metadata":{"merchant_id":"%s","refund_id":"%s"}}}}
            """.formatted(eventId, com.stripe.Stripe.API_VERSION, Instant.now().getEpochSecond(),
            refundId.toString().substring(0, 8), status, merchantId, refundId);
    }
}
