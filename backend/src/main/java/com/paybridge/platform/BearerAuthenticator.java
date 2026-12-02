package com.paybridge.platform;

import java.util.Optional;

/**
 * Turns a bearer credential into a principal. Implemented by the API key module and used by the
 * security filter chain, so the web layer does not depend on how keys are stored.
 */
public interface BearerAuthenticator {

    /** @return the principal for a valid, unrevoked credential of an active merchant; empty otherwise */
    Optional<PayBridgePrincipal> authenticate(String credential);
}
