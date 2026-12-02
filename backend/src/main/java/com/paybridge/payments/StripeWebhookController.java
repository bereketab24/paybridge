package com.paybridge.payments;

import com.paybridge.platform.SecurityEvents;
import com.stripe.exception.SignatureVerificationException;
import com.stripe.model.Event;
import com.stripe.net.Webhook;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Stripe webhook endpoints (F5). Public by design, so the signature is the only proof an event came
 * from Stripe (SR-10): it is checked against the raw body with the endpoint's own secret, rejecting
 * events older than 300 seconds, before the payload is parsed or acted on. A failure returns 400 with
 * no detail.
 *
 * <p>Platform events (Checkout Sessions, refunds) and Connect events (connected accounts) arrive at
 * separate endpoints with separate signing secrets.
 */
@RestController
class StripeWebhookController {

    static final int MAX_BODY_BYTES = 256 * 1024;
    static final long TOLERANCE_SECONDS = 300;

    private final WebhookProcessor processor;
    private final SecurityEvents events;
    private final String platformSecret;
    private final String connectSecret;

    StripeWebhookController(WebhookProcessor processor, SecurityEvents events,
                            @Value("${paybridge.stripe.webhook-secret}") String platformSecret,
                            @Value("${paybridge.stripe.connect-webhook-secret}") String connectSecret) {
        this.processor = processor;
        this.events = events;
        this.platformSecret = platformSecret;
        this.connectSecret = connectSecret;
    }

    @PostMapping(path = "/api/webhooks/stripe", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> platform(HttpServletRequest request) throws IOException {
        return receive(request, platformSecret, WebhookProcessor.Source.PLATFORM);
    }

    @PostMapping(path = "/api/webhooks/stripe/connect", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> connect(HttpServletRequest request) throws IOException {
        return receive(request, connectSecret, WebhookProcessor.Source.CONNECT);
    }

    private ResponseEntity<Void> receive(HttpServletRequest request, String secret, WebhookProcessor.Source source)
            throws IOException {
        if (request.getContentLengthLong() > MAX_BODY_BYTES) {
            return ResponseEntity.status(413).build();
        }
        byte[] body = readAtMost(request.getInputStream(), MAX_BODY_BYTES);
        if (body == null) {
            return ResponseEntity.status(413).build();
        }
        String signature = request.getHeader("Stripe-Signature");
        Event event;
        try {
            if (signature == null) {
                throw new SignatureVerificationException("Missing signature", null);
            }
            event = Webhook.constructEvent(new String(body, StandardCharsets.UTF_8), signature, secret, TOLERANCE_SECONDS);
        } catch (SignatureVerificationException e) {
            events.failure("webhook_signature_invalid", Map.of("endpoint", source));
            return ResponseEntity.badRequest().build();
        } catch (RuntimeException e) {
            // Correctly signed but not a parseable event (the JSON parser's exceptions are runtime ones).
            events.failure("webhook_payload_invalid", Map.of("endpoint", source));
            return ResponseEntity.badRequest().build();
        }
        processor.process(event, source);
        return ResponseEntity.ok().build();
    }

    /** @return the body, or null when it is larger than {@code limit} (chunked requests have no length). */
    private static byte[] readAtMost(InputStream in, int limit) throws IOException {
        byte[] bytes = in.readNBytes(limit + 1);
        return bytes.length > limit ? null : bytes;
    }
}
