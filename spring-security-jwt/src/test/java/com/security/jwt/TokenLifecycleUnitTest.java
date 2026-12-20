package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;

import com.security.jwt.config.JwtConfig;
import com.security.jwt.config.JwtProperties;
import com.security.jwt.config.ProductionCookieSecurityValidator;
import com.security.jwt.models.request.AuthenticationResponse;
import com.security.jwt.services.TokenHashService;

class TokenLifecycleUnitTest {

    @Test
    void jwtPropertiesUsesFiveMinuteAccessExpiryByDefault() {
        JwtProperties properties = new JwtProperties();
        assertThat(properties.getSecretKey().getExpiration()).isEqualTo(300_000L);
        assertThat(properties.getCookie().getAccessName()).isEqualTo("access_token");
        assertThat(properties.getCookie().getAccessPath()).isEqualTo("/api/v1");
        assertThat(properties.getCookie().getName()).isEqualTo("refresh_token");
        assertThat(properties.getCookie().getPath()).isEqualTo("/api/v1/auth");
    }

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
    void jwtConfigValidatesAccessTokenStatelesslyWithoutRepository() {
        JwtProperties properties = new JwtProperties();
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) (i + 11);
        }
        properties.getSecretKey().setValue(Base64.getEncoder().encodeToString(key));
        properties.setIssuer("test-issuer");
        properties.setAudience("test-audience");

        JwtConfig jwtConfig = new JwtConfig();
        JwtEncoder encoder = jwtConfig.jwtEncoder(properties);
        // Signature takes JwtProperties only — zero TokenRepository dependency.
        JwtDecoder decoder = jwtConfig.jwtDecoder(properties);

        Instant now = Instant.now();
        String validToken = encoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).type("JWT").build(),
                JwtClaimsSet.builder()
                        .issuer("test-issuer")
                        .audience(List.of("test-audience"))
                        .subject("alice")
                        .id(UUID.randomUUID().toString())
                        .issuedAt(now)
                        .notBefore(now)
                        .expiresAt(now.plus(5, ChronoUnit.MINUTES))
                        .claim("token_type", "ACCESS")
                        .claim("authorities", List.of("ROLE_USER"))
                        .build())).getTokenValue();

        Jwt decoded = decoder.decode(validToken);
        assertThat(decoded.getSubject()).isEqualTo("alice");

        String wrongKeyToken = new JwtConfig().jwtEncoder(otherProperties()).encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).type("JWT").build(),
                JwtClaimsSet.builder()
                        .issuer("test-issuer")
                        .audience(List.of("test-audience"))
                        .subject("alice")
                        .id(UUID.randomUUID().toString())
                        .issuedAt(now)
                        .notBefore(now)
                        .expiresAt(now.plus(5, ChronoUnit.MINUTES))
                        .claim("token_type", "ACCESS")
                        .build())).getTokenValue();
        assertThatThrownBy(() -> decoder.decode(wrongKeyToken)).isInstanceOf(JwtException.class);
    }

    @Test
    void productionCookieValidatorFailsFastWhenSecureDisabled() {
        JwtProperties properties = new JwtProperties();
        properties.getCookie().setSecure(false);
        ProductionCookieSecurityValidator validator = new ProductionCookieSecurityValidator(properties);

        assertThatThrownBy(validator::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("AUTH_COOKIE_SECURE=true");

        properties.getCookie().setSecure(true);
        validator.afterPropertiesSet();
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
    void authenticationResponseContainsOnlyMetadataFields() {
        AuthenticationResponse response = AuthenticationResponse.builder()
                .name("alice")
                .role("USER")
                .expiresIn(300L)
                .build();
        assertThat(response.getName()).isEqualTo("alice");
        assertThat(response.getRole()).isEqualTo("USER");
        assertThat(response.getExpiresIn()).isEqualTo(300L);
        assertThat(AuthenticationResponse.class.getDeclaredFields())
                .extracting(java.lang.reflect.Field::getName)
                .containsExactlyInAnyOrder("name", "role", "expiresIn");
    }

    private JwtProperties otherProperties() {
        JwtProperties other = new JwtProperties();
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) (i + 77);
        }
        other.getSecretKey().setValue(Base64.getEncoder().encodeToString(key));
        return other;
    }
}
