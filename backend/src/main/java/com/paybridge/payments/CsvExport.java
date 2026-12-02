package com.paybridge.payments;

import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;

/**
 * CSV for spreadsheet tools. Every field is quoted, and a field that a spreadsheet would read as a
 * formula (starting with =, +, -, @, tab or carriage return) is prefixed with an apostrophe, so a
 * payment description like {@code =HYPERLINK(...)} stays text (CSV injection, OWASP).
 */
final class CsvExport {

    private static final String HEADER = "id,created_at,amount,currency,status,refunded,description\r\n";

    private CsvExport() {
    }

    static String payments(List<PaymentService.Payment> rows) {
        StringBuilder out = new StringBuilder(HEADER);
        for (PaymentService.Payment p : rows) {
            out.append(field(p.id().toString())).append(',')
                .append(field(p.createdAt().toString())).append(',')
                .append(field(decimal(p.amount()))).append(',')
                .append(field(p.currency().toUpperCase(Locale.ROOT))).append(',')
                .append(field(p.status().name())).append(',')
                .append(field(decimal(p.refundedAmount()))).append(',')
                .append(field(p.description())).append("\r\n");
        }
        return out.toString();
    }

    static String field(String value) {
        String safe = value;
        if (!safe.isEmpty() && "=+-@\t\r".indexOf(safe.charAt(0)) >= 0) {
            safe = "'" + safe;
        }
        return "\"" + safe.replace("\"", "\"\"") + "\"";
    }

    private static String decimal(long minorUnits) {
        return BigDecimal.valueOf(minorUnits, 2).toPlainString();
    }
}
