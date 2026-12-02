package com.paybridge.audit;

import com.paybridge.platform.CurrentPrincipal;
import com.paybridge.platform.PayBridgePrincipal;
import com.paybridge.platform.TenantContext;
import java.sql.Types;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes audit entries (SR-17). Each entry is appended through the database's {@code audit_append}
 * function inside the caller's transaction, so the entry exists exactly when the action committed.
 *
 * <p>Entries belong to the transaction's tenant; with no tenant (a platform admin) they are platform
 * events. Callers pass identifiers and outcomes only, never secrets or personal data beyond masked
 * emails.
 */
@Service
public class AuditLog {

    private final JdbcClient jdbc;

    AuditLog(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void record(String action, String targetType, Object targetId, Map<String, ?> details) {
        PayBridgePrincipal principal = CurrentPrincipal.find().orElse(null);
        Map<String, String> sorted = new TreeMap<>();
        details.forEach((key, value) -> sorted.put(key, String.valueOf(value)));
        jdbc.sql("""
                SELECT audit_append(:merchant, :actor, :role, :action, :targetType, :targetId,
                                    CAST(:details AS jsonb))
                """)
            .param("merchant", TenantContext.currentTenant().orElse(null), Types.OTHER)
            .param("actor", principal == null ? "system" : principal.getName())
            .param("role", principal == null ? "SYSTEM" : principal.role().name())
            .param("action", action)
            .param("targetType", targetType)
            .param("targetId", String.valueOf(targetId))
            .param("details", toJson(sorted))
            .query(Long.class).single();
    }

    /** A flat JSON object of strings. Escaping follows RFC 8259, so no value can break out of its string. */
    static String toJson(Map<String, String> values) {
        StringBuilder out = new StringBuilder("{");
        values.forEach((key, value) -> {
            if (out.length() > 1) {
                out.append(',');
            }
            appendString(out, key);
            out.append(':');
            appendString(out, value);
        });
        return out.append('}').toString();
    }

    private static void appendString(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }
}
