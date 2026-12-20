package com.security.jwt.services;

import java.time.Instant;
import java.util.UUID;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.config.AccessTokenCookieService;
import com.security.jwt.config.JwtProperties;
import com.security.jwt.config.JwtService;
import com.security.jwt.config.RefreshCookieService;
import com.security.jwt.dto.UserResponse;
import com.security.jwt.exception.DuplicateUsernameException;
import com.security.jwt.exception.ForbiddenRoleException;
import com.security.jwt.exception.InvalidTokenException;
import com.security.jwt.models.auth.Role;
import com.security.jwt.models.auth.User;
import com.security.jwt.models.request.AuthenticationRequest;
import com.security.jwt.models.request.AuthenticationResponse;
import com.security.jwt.models.request.RegisterRequest;
import com.security.jwt.models.token.Token;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.models.token.TokenType;
import com.security.jwt.repository.TokenRepository;
import com.security.jwt.repository.UserRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthenticationService {

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final TokenHashService tokenHashService;
    private final AccessTokenCookieService accessTokenCookieService;
    private final RefreshCookieService refreshCookieService;
    private final AuthenticationManager authenticationManager;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public AuthenticationResponse register(RegisterRequest request, HttpServletResponse response) {
        String requestedRole = request.getRole();
        if (requestedRole != null && !requestedRole.isBlank()
                && !Role.USER.name().equalsIgnoreCase(requestedRole.trim())) {
            throw new ForbiddenRoleException("Public registration only allows the USER role");
        }

        String normalizedUsername = request.getUsername().trim();
        if (userRepository.existsUserByUsername(normalizedUsername)) {
            throw new DuplicateUsernameException("Username is already taken");
        }

        User user = User.builder()
                .username(normalizedUsername)
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.USER)
                .build();
        User savedUser = userRepository.saveAndFlush(user);

        String familyId = UUID.randomUUID().toString();
        return issueTokenPair(savedUser, familyId, response);
    }

    @Transactional
    public AuthenticationResponse login(AuthenticationRequest request, HttpServletResponse response) {
        String normalizedUsername = request.getUsername().trim();
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(normalizedUsername, request.getPassword()));

        User user = userRepository.findByUsername(normalizedUsername)
                .orElseThrow(() -> new InvalidTokenException("Invalid credentials"));

        // Rotate session cleanly by revoking previous refresh tokens and issuing a fresh family.
        tokenRepository.revokeAllUserTokens(user.getId(), Instant.now());

        String familyId = UUID.randomUUID().toString();
        return issueTokenPair(user, familyId, response);
    }

    @Transactional(noRollbackFor = InvalidTokenException.class)
    public AuthenticationResponse refreshToken(HttpServletRequest request, HttpServletResponse response) {
        String rawRefreshToken = refreshCookieService.extractRefreshToken(request)
                .orElseThrow(() -> {
                    clearAuthCookies(response);
                    return new InvalidTokenException("Refresh token is missing");
                });

        String tokenHash = tokenHashService.sha256Hex(rawRefreshToken);
        Token storedToken = tokenRepository
                .findForUpdateByTokenHashAndCategory(tokenHash, TokenCategory.REFRESH)
                .orElseThrow(() -> {
                    clearAuthCookies(response);
                    return new InvalidTokenException("Invalid refresh token");
                });

        Instant now = Instant.now();

        // Reuse detection: presenting an already-rotated or revoked refresh token revokes the entire family.
        if (storedToken.isRevoked() || storedToken.getReplacedById() != null) {
            if (storedToken.getFamilyId() != null) {
                log.warn("Refresh token reuse detected for family {}; revoking family", storedToken.getFamilyId());
                tokenRepository.revokeTokenFamily(storedToken.getFamilyId(), now);
            }
            clearAuthCookies(response);
            throw new InvalidTokenException("Refresh token reuse detected; session revoked");
        }

        if (storedToken.isExpired()
                || (storedToken.getExpiresAt() != null && !storedToken.getExpiresAt().isAfter(now))) {
            storedToken.setExpired(true);
            storedToken.setRevoked(true);
            storedToken.setRevokedAt(now);
            tokenRepository.save(storedToken);
            clearAuthCookies(response);
            throw new InvalidTokenException("Refresh token expired");
        }

        User user = userRepository.findById(storedToken.getUser().getId())
                .orElseThrow(() -> {
                    clearAuthCookies(response);
                    return new InvalidTokenException("User no longer exists");
                });

        String familyId = storedToken.getFamilyId() != null
                ? storedToken.getFamilyId()
                : UUID.randomUUID().toString();

        // Revoke previous active refresh tokens in this family before storing the rotated one.
        tokenRepository.revokeTokenFamily(familyId, now);

        IssuedPair pair = issueStatelessAccessAndPersistRefresh(user, familyId, now);
        storedToken.setExpired(true);
        storedToken.setRevoked(true);
        storedToken.setRevokedAt(now);
        storedToken.setReplacedById(pair.refreshEntity().getId());
        tokenRepository.save(storedToken);

        setAuthCookies(response, pair);
        return pair.response();
    }

    @Transactional(readOnly = true)
    public UserResponse getCurrentUser(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new InvalidTokenException("Authenticated user not found"));
        return UserResponse.builder()
                .id(user.getId())
                .username(user.getUsername())
                .role(user.getRole().name())
                .build();
    }

    private AuthenticationResponse issueTokenPair(User user, String familyId, HttpServletResponse response) {
        IssuedPair pair = issueStatelessAccessAndPersistRefresh(user, familyId, Instant.now());
        setAuthCookies(response, pair);
        return pair.response();
    }

    /**
     * Issues a stateless signed access JWT (NOT persisted in PostgreSQL) and persists only the
     * SHA-256 digest of a new cryptographically random opaque refresh token.
     */
    private IssuedPair issueStatelessAccessAndPersistRefresh(User user, String familyId, Instant now) {
        JwtService.IssuedAccessToken accessToken = jwtService.issueAccessToken(user);

        String rawRefreshToken = tokenHashService.generateOpaqueToken();
        Instant refreshExpiresAt = now.plusMillis(jwtProperties.getRefreshToken().getExpiration());
        Token refreshEntity = Token.builder()
                .user(user)
                .tokenCategory(TokenCategory.REFRESH)
                .tokenType(TokenType.BEARER)
                .tokenHash(tokenHashService.sha256Hex(rawRefreshToken))
                .familyId(familyId)
                .issuedAt(now)
                .expiresAt(refreshExpiresAt)
                .expired(false)
                .revoked(false)
                .build();
        Token savedRefresh = tokenRepository.save(refreshEntity);

        AuthenticationResponse response = AuthenticationResponse.builder()
                .name(user.getUsername())
                .role(user.getRole().name())
                .expiresIn(accessToken.expiresInSeconds())
                .build();

        return new IssuedPair(response, accessToken.tokenValue(), rawRefreshToken, savedRefresh);
    }

    private void setAuthCookies(HttpServletResponse response, IssuedPair pair) {
        accessTokenCookieService.addAccessCookie(response, pair.rawAccessToken());
        refreshCookieService.addRefreshCookie(response, pair.rawRefreshToken());
    }

    private void clearAuthCookies(HttpServletResponse response) {
        accessTokenCookieService.clearAccessCookie(response);
        refreshCookieService.clearRefreshCookie(response);
    }

    private record IssuedPair(
            AuthenticationResponse response,
            String rawAccessToken,
            String rawRefreshToken,
            Token refreshEntity) {
    }
}
