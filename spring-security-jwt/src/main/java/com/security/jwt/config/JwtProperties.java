package com.security.jwt.config;

import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.boot.context.properties.ConfigurationProperties;

import lombok.Data;

@Data
@ConfigurationProperties(prefix = "application.security.jwt")
public class JwtProperties {

    private SecretKeyConfig secretKey = new SecretKeyConfig();
    private RefreshTokenConfig refreshToken = new RefreshTokenConfig();
    private CookieConfig cookie = new CookieConfig();
    private String issuer = "spring-security-jwt";
    private String audience = "spring-security-jwt-angular";
    private String cleanupCron = "0 0 * * * *";
    private int cleanupRetentionDays = 7;

    public SecretKey resolveSecretKey() {
        String raw = secretKey.getValue();
        if (raw == null || raw.isBlank()) {
            throw new IllegalStateException("JWT secret key (application.security.jwt.secret-key.value / JWT_SECRET) must be configured");
        }
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("JWT secret key must be valid Base64", ex);
        }
        if (keyBytes.length < 32) {
            throw new IllegalStateException("JWT secret key must decode to at least 256 bits (32 bytes) for HS256");
        }
        return new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    @Data
    public static class SecretKeyConfig {
        private String value;
        private long expiration = 300_000L;
    }

    @Data
    public static class RefreshTokenConfig {
        private long expiration = 604_800_000L;
    }

    @Data
    public static class CookieConfig {
        private String accessName = "access_token";
        private String accessPath = "/api/v1";
        private String name = "refresh_token";
        private boolean secure = true;
        private String sameSite = "Lax";
        private String path = "/api/v1/auth";
    }
}
