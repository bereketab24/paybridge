package com.paybridge.support;

import com.paybridge.platform.Notifier;
import java.time.Duration;
import java.time.Instant;
import java.util.Deque;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Captures outgoing messages so tests can follow invitation and reset links. */
public final class RecordingNotifier implements Notifier {

    private static final Pattern TOKEN = Pattern.compile("#token=([A-Za-z0-9_-]+)");

    private final Deque<Message> messages = new ConcurrentLinkedDeque<>();

    @Override
    public void send(String to, String subject, String body) {
        messages.addFirst(new Message(to, subject, body));
    }

    /** The token from the latest message to {@code to} whose link contains {@code path}. Waits up to 5 s. */
    public String latestToken(String to, String path) {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(5));
        while (Instant.now().isBefore(deadline)) {
            for (Message message : messages) {
                if (message.to().equalsIgnoreCase(to) && message.body().contains(path + "#token=")) {
                    Matcher matcher = TOKEN.matcher(message.body());
                    if (matcher.find()) {
                        return matcher.group(1);
                    }
                }
            }
            try {
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
        }
        throw new AssertionError("No message to " + to + " with a " + path + " link");
    }

    /** Whether a message to {@code to} whose subject contains {@code subjectPart} was sent. */
    public boolean received(String to, String subjectPart) {
        return messages.stream().anyMatch(m -> m.to().equalsIgnoreCase(to) && m.subject().contains(subjectPart));
    }

    record Message(String to, String subject, String body) {
    }
}
