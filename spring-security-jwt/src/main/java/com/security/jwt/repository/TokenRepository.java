package com.security.jwt.repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.security.jwt.models.token.Token;
import com.security.jwt.models.token.TokenCategory;

import jakarta.persistence.LockModeType;

public interface TokenRepository extends JpaRepository<Token, Long> {

    @Query("""
            select t from Token t
            where t.user.id = :userId and (t.expired = false and t.revoked = false)
            """)
    List<Token> findAllValidTokensByUser(@Param("userId") Integer userId);

    Optional<Token> findByJtiAndTokenCategory(String jti, TokenCategory tokenCategory);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            select t from Token t
            where t.tokenHash = :tokenHash and t.tokenCategory = :category
            """)
    Optional<Token> findForUpdateByTokenHashAndCategory(
            @Param("tokenHash") String tokenHash,
            @Param("category") TokenCategory category);

    Optional<Token> findByTokenHashAndTokenCategory(String tokenHash, TokenCategory tokenCategory);

    @Query("""
            select count(t) > 0 from Token t
            where t.jti = :jti
              and t.tokenCategory = com.security.jwt.models.token.TokenCategory.ACCESS
              and t.expired = false
              and t.revoked = false
              and (t.expiresAt is null or t.expiresAt > :now)
            """)
    boolean isAccessTokenActive(@Param("jti") String jti, @Param("now") Instant now);

    @Modifying(flushAutomatically = true)
    @Query("""
            update Token t
            set t.expired = true, t.revoked = true, t.revokedAt = :revokedAt
            where t.familyId = :familyId and (t.expired = false or t.revoked = false)
            """)
    int revokeTokenFamily(@Param("familyId") String familyId, @Param("revokedAt") Instant revokedAt);

    @Modifying(flushAutomatically = true)
    @Query("""
            update Token t
            set t.expired = true, t.revoked = true, t.revokedAt = :revokedAt
            where t.user.id = :userId and (t.expired = false or t.revoked = false)
            """)
    int revokeAllUserTokens(@Param("userId") Integer userId, @Param("revokedAt") Instant revokedAt);

    @Modifying
    @Query("""
            delete from Token t
            where (t.expiresAt is not null and t.expiresAt < :cutoff)
               or (t.revoked = true and t.revokedAt is not null and t.revokedAt < :cutoff)
            """)
    int deleteExpiredAndOldRevokedTokens(@Param("cutoff") Instant cutoff);
}
