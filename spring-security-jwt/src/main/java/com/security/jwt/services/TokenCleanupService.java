package com.security.jwt.services;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.config.JwtProperties;
import com.security.jwt.repository.TokenRepository;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Service
@RequiredArgsConstructor
@Slf4j
public class TokenCleanupService {

    private final TokenRepository tokenRepository;
    private final JwtProperties jwtProperties;

    @Scheduled(cron = "${application.security.jwt.cleanup-cron:0 0 * * * *}")
    @Transactional
    public int purgeExpiredTokens() {
        Instant cutoff = Instant.now().minus(jwtProperties.getCleanupRetentionDays(), ChronoUnit.DAYS);
        int deleted = tokenRepository.deleteExpiredAndOldRevokedTokens(cutoff);
        if (deleted > 0) {
            log.info("Purged {} expired/revoked token records older than {}", deleted, cutoff);
        }
        return deleted;
    }
}
