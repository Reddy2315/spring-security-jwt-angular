package com.security.jwt.config;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import lombok.RequiredArgsConstructor;

/**
 * Fails application startup immediately in the production profile if Secure cookies are disabled.
 */
@Component
@Profile("prod")
@RequiredArgsConstructor
public class ProductionCookieSecurityValidator implements InitializingBean {

    private final JwtProperties jwtProperties;

    @Override
    public void afterPropertiesSet() {
        if (!jwtProperties.getCookie().isSecure()) {
            throw new IllegalStateException(
                    "Production profile requires AUTH_COOKIE_SECURE=true for HttpOnly auth and CSRF cookies");
        }
    }
}
