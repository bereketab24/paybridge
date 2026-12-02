package com.paybridge.platform;

/** Sends a message to a person, such as an invitation link, reset link or payout-change alert. */
public interface Notifier {

    void send(String to, String subject, String body);
}
