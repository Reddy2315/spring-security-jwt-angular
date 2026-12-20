package com.security.jwt.config;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import com.security.jwt.models.auth.User;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class JwtService {

    private final JwtEncoder jwtEncoder;
    private final JwtDecoder jwtDecoder;
    private final JwtProperties jwtProperties;

    public IssuedAccessToken issueAccessToken(User user) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plusMillis(jwtProperties.getSecretKey().getExpiration());
        String jti = UUID.randomUUID().toString();

        List<String> authorities = user.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(jwtProperties.getIssuer())
                .audience(List.of(jwtProperties.getAudience()))
                .subject(user.getUsername())
                .id(jti)
                .issuedAt(issuedAt)
                .notBefore(issuedAt)
                .expiresAt(expiresAt)
                .claim("role", user.getRole().name())
                .claim("authorities", authorities)
                .claim("token_type", "ACCESS")
                .build();

        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256)
                .type("JWT")
                .build();

        String tokenValue = jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        long expiresInSeconds = Math.max(1L, jwtProperties.getSecretKey().getExpiration() / 1000L);
        return new IssuedAccessToken(tokenValue, jti, issuedAt, expiresAt, expiresInSeconds);
    }

    public Jwt decode(String tokenValue) {
        return jwtDecoder.decode(tokenValue);
    }

    public record IssuedAccessToken(
            String tokenValue,
            String jti,
            Instant issuedAt,
            Instant expiresAt,
            long expiresInSeconds) {
    }
}
