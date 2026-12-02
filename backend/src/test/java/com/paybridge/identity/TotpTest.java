package com.paybridge.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

/** RFC 6238 Appendix B test vectors (SHA-1 key), truncated to the 6 digits PayBridge uses. */
class TotpTest {

    private static final byte[] RFC_KEY = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
    private static final String RFC_SECRET = Base32.encode(RFC_KEY);

    @ParameterizedTest
    @CsvSource({
        "59,          287082",
        "1111111109,  081804",
        "1111111111,  050471",
        "1234567890,  005924",
        "2000000000,  279037",
        "20000000000, 353130"
    })
    void matchesRfc6238Vectors(long epochSeconds, String expected) {
        assertThat(Totp.code(RFC_KEY, epochSeconds / Totp.PERIOD_SECONDS, 6)).isEqualTo(expected);
        assertThat(Totp.verify(RFC_SECRET, expected, epochSeconds, 0)).isEqualTo(epochSeconds / Totp.PERIOD_SECONDS);
    }

    @Test
    void acceptsOneStepOfDriftEitherSideAndNoMore() {
        long now = 1_234_567_890L;
        long step = now / Totp.PERIOD_SECONDS;
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_KEY, step - 1, 6), now, 0)).isEqualTo(step - 1);
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_KEY, step + 1, 6), now, 0)).isEqualTo(step + 1);
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_KEY, step - 2, 6), now, 0)).isEqualTo(-1);
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_KEY, step + 2, 6), now, 0)).isEqualTo(-1);
    }

    @Test
    void rejectsACodeWhoseStepWasAlreadyUsed() {
        long now = 1_234_567_890L;
        long step = now / Totp.PERIOD_SECONDS;
        String code = Totp.code(RFC_KEY, step, 6);
        assertThat(Totp.verify(RFC_SECRET, code, now, step)).isEqualTo(-1);
        assertThat(Totp.verify(RFC_SECRET, Totp.code(RFC_KEY, step - 1, 6), now, step)).isEqualTo(-1);
    }

    @Test
    void rejectsMalformedCodes() {
        assertThat(Totp.verify(RFC_SECRET, null, 59, 0)).isEqualTo(-1);
        assertThat(Totp.verify(RFC_SECRET, "28708", 59, 0)).isEqualTo(-1);
        assertThat(Totp.verify(RFC_SECRET, "2870820", 59, 0)).isEqualTo(-1);
        assertThat(Totp.verify(RFC_SECRET, "28708a", 59, 0)).isEqualTo(-1);
    }

    @Test
    void newSecretsAre160BitsAndUnique() {
        String first = Totp.newSecret();
        assertThat(Base32.decode(first)).hasSize(20);
        assertThat(first).isNotEqualTo(Totp.newSecret());
    }

    @Test
    void otpauthUriCarriesIssuerAndParameters() {
        assertThat(Totp.otpauthUri("ABC", "jan@example.test"))
            .isEqualTo("otpauth://totp/PayBridge%3Ajan%40example.test?secret=ABC&issuer=PayBridge"
                + "&algorithm=SHA1&digits=6&period=30");
    }
}
