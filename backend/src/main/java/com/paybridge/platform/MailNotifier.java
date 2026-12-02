package com.paybridge.platform;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

/**
 * Sends notifications by mail (Mailpit locally). When no mail server is configured the message is
 * dropped and only the masked recipient is logged: message bodies carry single-use links, which must
 * never reach a log (SR-16).
 */
@Component
class MailNotifier implements Notifier {

    private static final Logger LOG = LoggerFactory.getLogger(MailNotifier.class);

    private final ObjectProvider<JavaMailSender> mailSender;

    MailNotifier(ObjectProvider<JavaMailSender> mailSender) {
        this.mailSender = mailSender;
    }

    @Override
    public void send(String to, String subject, String body) {
        JavaMailSender sender = mailSender.getIfAvailable();
        if (sender == null) {
            LOG.warn("Mail is not configured; message to {} was not sent", Masking.email(to));
            return;
        }
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom("PayBridge <no-reply@paybridge.local>");
        message.setTo(to);
        message.setSubject(subject);
        message.setText(body);
        sender.send(message);
    }
}
