package com.security.jwt.services;

import java.time.Instant;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.config.AccessTokenCookieService;
import com.security.jwt.config.RefreshCookieService;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.repository.TokenRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

/**
 * Revokes the server-side refresh-token family and clears both HttpOnly auth cookies.
 * Because access JWTs are stateless, an already-issued access JWT may remain valid until its
 * short expiry (default 5 minutes).
 */
@Service
@RequiredArgsConstructor
public class LogoutService implements LogoutHandler {

    private final TokenRepository tokenRepository;
    private final TokenHashService tokenHashService;
    private final AccessTokenCookieService accessTokenCookieService;
    private final RefreshCookieService refreshCookieService;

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

        accessTokenCookieService.clearAccessCookie(response);
        refreshCookieService.clearRefreshCookie(response);
    }
}
