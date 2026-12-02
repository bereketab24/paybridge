package com.paybridge.identity;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class PasswordPolicyTest {

    private final PasswordPolicy policy = new PasswordPolicy();

    @Test
    void acceptsTwelveToOneHundredTwentyEightCharacters() {
        assertThatCode(() -> policy.validate("tq7-vlm-x2pk")).doesNotThrowAnyException();
        assertThatCode(() -> policy.validate("k".repeat(127) + "z")).doesNotThrowAnyException();
    }

    @Test
    void rejectsShortAndOverlongPasswords() {
        assertThatThrownBy(() -> policy.validate("tq7-vlm-x2p")).isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
        assertThatThrownBy(() -> policy.validate("k".repeat(129))).isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
        assertThatThrownBy(() -> policy.validate(null)).isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
    }

    @Test
    void countsCharactersNotUtf16Units() {
        // Twelve emoji are 24 UTF-16 units but twelve characters, so they meet the minimum exactly.
        assertThatCode(() -> policy.validate("🔒".repeat(12))).doesNotThrowAnyException();
        assertThatThrownBy(() -> policy.validate("🔒".repeat(11)))
            .isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
    }

    @Test
    void rejectsCommonPasswordsInAnyCase() {
        assertThatThrownBy(() -> policy.validate("unbelievable")).isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
        assertThatThrownBy(() -> policy.validate("UnBelievable")).isInstanceOf(PasswordPolicy.PasswordRejectedException.class);
    }
}
