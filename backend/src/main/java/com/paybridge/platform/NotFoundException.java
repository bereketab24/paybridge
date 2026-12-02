package com.paybridge.platform;

import java.io.Serial;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * 404 for anything the caller may not see, including another tenant's objects (SR-06): the response
 * never confirms that the object exists.
 */
public class NotFoundException extends ResponseStatusException {

    @Serial
    private static final long serialVersionUID = 1L;

    public NotFoundException() {
        super(HttpStatus.NOT_FOUND, "Not found");
    }
}
