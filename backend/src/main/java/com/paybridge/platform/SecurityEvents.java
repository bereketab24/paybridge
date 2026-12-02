package com.paybridge.platform;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.LoggingEventBuilder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Structured security event log (SR-16). Every event carries type, outcome, actor, tenant, source IP
 * and the request's correlation id (added from the MDC by the structured log format).
 *
 * <p>Callers must never pass secrets: no passwords, codes, tokens, session ids or API keys, and
 * customer emails only through {@link Masking#email(String)}.
 */
@Component
public class SecurityEvents {

    private static final Logger LOG = LoggerFactory.getLogger("paybridge.security");

    public void success(String type, Map<String, ?> details) {
        emit(type, "success", details);
    }

    public void failure(String type, Map<String, ?> details) {
        emit(type, "failure", details);
    }

    private void emit(String type, String outcome, Map<String, ?> details) {
        LoggingEventBuilder event = ("failure".equals(outcome) ? LOG.atWarn() : LOG.atInfo())
            .setMessage("security_event " + type)
            .addKeyValue("event_type", type)
            .addKeyValue("event_outcome", outcome)
            .addKeyValue("actor", CurrentPrincipal.find().map(PayBridgePrincipal::getName).orElse("anonymous"))
            .addKeyValue("tenant", TenantContext.currentTenant().map(Object::toString).orElse("none"))
            .addKeyValue("source_ip", sourceIp());
        details.forEach((key, value) -> event.addKeyValue(key, String.valueOf(value)));
        event.log();
    }

    private static String sourceIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            HttpServletRequest request = attributes.getRequest();
            return request.getRemoteAddr();
        }
        return "none";
    }
}
