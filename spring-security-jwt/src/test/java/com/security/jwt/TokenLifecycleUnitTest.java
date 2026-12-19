package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;

import com.security.jwt.config.JwtProperties;
import com.security.jwt.models.request.AuthenticationResponse;
import com.security.jwt.services.TokenHashService;

class TokenLifecycleUnitTest {

    @Test
    void jwtPropertiesRejectsMissingSecret() {
        JwtProperties properties = new JwtProperties();
        properties.getSecretKey().setValue("");
        assertThatThrownBy(properties::resolveSecretKey)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must be configured");
    }

    @Test
    void jwtPropertiesRejectsShortSecret() {
        JwtProperties properties = new JwtProperties();
        properties.getSecretKey().setValue(Base64.getEncoder().encodeToString("too-short-secret".getBytes()));
        assertThatThrownBy(properties::resolveSecretKey)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("256 bits");
    }

    @Test
    void jwtPropertiesAcceptsStrongBase64Secret() {
        JwtProperties properties = new JwtProperties();
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) (i + 1);
        }
        properties.getSecretKey().setValue(Base64.getEncoder().encodeToString(key));
        assertThat(properties.resolveSecretKey().getEncoded()).hasSize(32);
    }

    @Test
    void tokenHashServiceGeneratesUniqueOpaqueTokensAndDeterministicHashes() {
        TokenHashService service = new TokenHashService();
        String t1 = service.generateOpaqueToken();
        String t2 = service.generateOpaqueToken();

        assertThat(t1).isNotEqualTo(t2).hasSizeGreaterThanOrEqualTo(64);
        assertThat(service.sha256Hex(t1))
                .hasSize(64)
                .isEqualTo(service.sha256Hex(t1))
                .isNotEqualTo(service.sha256Hex(t2));
    }

    @Test
    void authenticationResponseToStringExcludesAccessToken() {
        AuthenticationResponse response = AuthenticationResponse.builder()
                .accessToken("super-secret-jwt-value")
                .tokenType("Bearer")
                .expiresIn(900L)
                .name("alice")
                .role("USER")
                .build();
        assertThat(response.toString()).doesNotContain("super-secret-jwt-value");
    }
}
