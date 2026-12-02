package com.paybridge.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class SecretCipherTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private final SecretCipher cipher = new SecretCipher(KEY);

    @Test
    void roundTripsForTheSameOwner() {
        String encrypted = cipher.encrypt("JBSWY3DPEHPK3PXP", "user:1");
        assertThat(encrypted).doesNotContain("JBSWY3DPEHPK3PXP");
        assertThat(cipher.decrypt(encrypted, "user:1")).isEqualTo("JBSWY3DPEHPK3PXP");
    }

    @Test
    void usesAFreshNonceForEveryEncryption() {
        assertThat(cipher.encrypt("same", "user:1")).isNotEqualTo(cipher.encrypt("same", "user:1"));
    }

    @Test
    void ciphertextCopiedToAnotherUserDoesNotDecrypt() {
        String encrypted = cipher.encrypt("JBSWY3DPEHPK3PXP", "user:1");
        assertThatThrownBy(() -> cipher.decrypt(encrypted, "user:2")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void tamperedCiphertextIsRejected() {
        byte[] data = Base64.getDecoder().decode(cipher.encrypt("JBSWY3DPEHPK3PXP", "user:1"));
        data[data.length - 1] ^= 1;
        String tampered = Base64.getEncoder().encodeToString(data);
        assertThatThrownBy(() -> cipher.decrypt(tampered, "user:1")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void anotherKeyCannotDecrypt() {
        byte[] other = new byte[32];
        other[0] = 1;
        SecretCipher otherCipher = new SecretCipher(Base64.getEncoder().encodeToString(other));
        String encrypted = cipher.encrypt("JBSWY3DPEHPK3PXP", "user:1");
        assertThatThrownBy(() -> otherCipher.decrypt(encrypted, "user:1")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void refusesKeysThatAreNot256Bits() {
        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);
        assertThatThrownBy(() -> new SecretCipher(shortKey)).isInstanceOf(IllegalStateException.class);
    }
}
