package com.paybridge.identity;

import java.util.UUID;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Component;

/**
 * Ends every session of a user at once, using the principal index Spring Session keeps (SR-01, SR-04).
 * Possible only because sessions are server-side (D2): a self-contained token could not be revoked.
 */
@Component
class SessionRevoker {

    private final FindByIndexNameSessionRepository<? extends Session> sessions;

    SessionRevoker(FindByIndexNameSessionRepository<? extends Session> sessions) {
        this.sessions = sessions;
    }

    void revokeAll(UUID userId) {
        // Spring Session indexes each session by the principal name, which is the user id.
        sessions.findByPrincipalName(userId.toString()).keySet().forEach(sessions::deleteById);
    }
}
