package com.security.jwt.config;

import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class AccessTokenCookieService {

    private final JwtProperties jwtProperties;

    public void addAccessCookie(HttpServletResponse response, String rawJwt) {
        JwtProperties.CookieConfig cookieConfig = jwtProperties.getCookie();
        Duration maxAge = Duration.ofMillis(jwtProperties.getSecretKey().getExpiration());
        ResponseCookie cookie = ResponseCookie.from(cookieConfig.getAccessName(), rawJwt)
                .httpOnly(true)
                .secure(cookieConfig.isSecure())
                .sameSite(cookieConfig.getSameSite())
                .path(cookieConfig.getAccessPath())
                .maxAge(maxAge)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public void clearAccessCookie(HttpServletResponse response) {
        JwtProperties.CookieConfig cookieConfig = jwtProperties.getCookie();
        ResponseCookie cookie = ResponseCookie.from(cookieConfig.getAccessName(), "")
                .httpOnly(true)
                .secure(cookieConfig.isSecure())
                .sameSite(cookieConfig.getSameSite())
                .path(cookieConfig.getAccessPath())
                .maxAge(Duration.ZERO)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public Optional<String> extractAccessToken(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null || cookies.length == 0) {
            return Optional.empty();
        }
        String cookieName = jwtProperties.getCookie().getAccessName();
        return Arrays.stream(cookies)
                .filter(c -> cookieName.equals(c.getName()))
                .map(Cookie::getValue)
                .filter(val -> val != null && !val.isBlank())
                .findFirst();
    }
}
