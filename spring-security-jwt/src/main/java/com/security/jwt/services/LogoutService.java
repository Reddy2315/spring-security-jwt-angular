package com.security.jwt.services;

import java.time.Instant;

import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.config.RefreshCookieService;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.repository.TokenRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class LogoutService implements LogoutHandler {

    private final TokenRepository tokenRepository;
    private final TokenHashService tokenHashService;
    private final RefreshCookieService refreshCookieService;
    private final JwtDecoder jwtDecoder;

    @Override
    @Transactional
    public void logout(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        Instant now = Instant.now();

        refreshCookieService.extractRefreshToken(request).ifPresent(rawRefresh -> {
            String hash = tokenHashService.sha256Hex(rawRefresh);
            tokenRepository.findByTokenHashAndTokenCategory(hash, TokenCategory.REFRESH).ifPresent(token -> {
                if (token.getFamilyId() != null) {
                    tokenRepository.revokeTokenFamily(token.getFamilyId(), now);
                } else {
                    token.setExpired(true);
                    token.setRevoked(true);
                    token.setRevokedAt(now);
                    tokenRepository.save(token);
                }
            });
        });

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String rawJwt = authHeader.substring(7);
            try {
                Jwt jwt = jwtDecoder.decode(rawJwt);
                String jti = jwt.getId();
                if (jti != null && !jti.isBlank()) {
                    tokenRepository.findByJtiAndTokenCategory(jti, TokenCategory.ACCESS).ifPresent(token -> {
                        if (token.getFamilyId() != null) {
                            tokenRepository.revokeTokenFamily(token.getFamilyId(), now);
                        } else {
                            token.setExpired(true);
                            token.setRevoked(true);
                            token.setRevokedAt(now);
                            tokenRepository.save(token);
                        }
                    });
                }
            } catch (JwtException ignored) {
                // Token may already be expired, revoked, or malformed; proceed with clearing cookies.
            }
        }

        refreshCookieService.clearRefreshCookie(response);
    }
}
