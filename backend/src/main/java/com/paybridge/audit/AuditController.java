package com.paybridge.audit;

import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Audit log views (F8). There is no tenant filter in the query: row-level security decides which
 * entries the caller sees, merchant events for owners and auditors, platform events for admins.
 */
@RestController
@RequestMapping("/api/audit")
class AuditController {

    private static final int PAGE_SIZE = 100;

    private final JdbcClient jdbc;

    AuditController(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** Newest first; pass the last {@code seq} you received as {@code before} for the next page. */
    @GetMapping
    @PreAuthorize("@access.has('VIEW_AUDIT_LOG')")
    @Transactional(readOnly = true)
    public List<AuditEntry> list(@RequestParam(name = "before", required = false) Long before) {
        return jdbc.sql("""
                SELECT seq, occurred_at, actor, actor_role, action, target_type, target_id, details::text AS details, hash
                FROM audit_log
                WHERE (CAST(:before AS bigint) IS NULL OR seq < :before)
                ORDER BY seq DESC
                LIMIT :limit
                """)
            .param("before", before, Types.BIGINT)
            .param("limit", PAGE_SIZE)
            .query((rs, row) -> new AuditEntry(rs.getLong("seq"),
                rs.getObject("occurred_at", OffsetDateTime.class).toInstant(), rs.getString("actor"), rs.getString("actor_role"), rs.getString("action"), rs.getString("target_type"),
                rs.getString("target_id"), rs.getString("details"), rs.getString("hash")))
            .list();
    }

    /** Recomputes the whole hash chain; an admin's tamper check (SR-17 acceptance criterion 2). */
    @GetMapping("/verify")
    @PreAuthorize("hasRole('PLATFORM_ADMIN')")
    @Transactional(readOnly = true)
    public Map<String, Object> verify() {
        // Sequence numbers start at 1, so 0 stands for "no broken entry".
        long broken = jdbc.sql("SELECT coalesce(audit_verify(), 0)").query(Long.class).single();
        return broken == 0 ? Map.of("intact", true) : Map.of("intact", false, "firstBrokenSeq", broken);
    }

    public record AuditEntry(long seq, Instant occurredAt, String actor, String actorRole, String action,
                             String targetType, String targetId, String details, String hash) {
    }
}
