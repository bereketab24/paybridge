/**
 * Shared security kernel used by every module: the authenticated principal, roles, tenant context,
 * the tenant-aware transaction manager, security event logging and outbound notifications.
 * It depends on no other PayBridge module.
 */
@ApplicationModule(displayName = "Platform")
package com.paybridge.platform;

import org.springframework.modulith.ApplicationModule;
