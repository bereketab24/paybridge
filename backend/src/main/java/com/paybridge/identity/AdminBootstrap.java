package com.paybridge.identity;

import com.paybridge.platform.Masking;
import com.paybridge.platform.Role;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Creates the first platform admin's invitation on an empty system. The operator generates the token
 * and supplies it through the environment, so no secret is ever generated, printed or logged.
 * Does nothing once any platform admin exists.
 */
@Component
@Profile("!migrate")
class AdminBootstrap implements ApplicationRunner {

    private static final Logger LOG = LoggerFactory.getLogger(AdminBootstrap.class);
    private static final int MIN_TOKEN_LENGTH = 32;

    private final UserRepository users;
    private final InvitationService invitations;
    private final String email;
    private final String token;

    AdminBootstrap(UserRepository users, InvitationService invitations,
                   @Value("${paybridge.bootstrap.admin-email:}") String email,
                   @Value("${paybridge.bootstrap.admin-invite-token:}") String token) {
        this.users = users;
        this.invitations = invitations;
        this.email = email;
        this.token = token;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (email.isBlank() || token.isBlank() || users.platformAdminExists()) {
            return;
        }
        if (token.length() < MIN_TOKEN_LENGTH) {
            throw new IllegalStateException("paybridge.bootstrap.admin-invite-token must be at least 32 characters");
        }
        if (users.emailExists(email) || invitations.hasOpenInvitation(email)) {
            return;
        }
        invitations.inviteWithToken(email, Role.PLATFORM_ADMIN, null, token);
        LOG.info("Bootstrap platform admin invitation created for {}", Masking.email(email));
    }
}
