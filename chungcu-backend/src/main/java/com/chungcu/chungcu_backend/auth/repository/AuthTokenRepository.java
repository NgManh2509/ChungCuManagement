package com.chungcu.chungcu_backend.auth.repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import com.chungcu.chungcu_backend.auth.entity.AuthToken;
import com.chungcu.chungcu_backend.auth.entity.AuthTokenType;

// Repository quản lý token kích hoạt tài khoản và đặt lại mật khẩu dùng một lần
public interface AuthTokenRepository extends JpaRepository<AuthToken, UUID> {

    Optional<AuthToken> findByTokenHashAndTokenType(String tokenHash, AuthTokenType tokenType);

    @Modifying
    @Query("UPDATE AuthToken t SET t.usedAt = :now WHERE t.user.id = :userId AND t.tokenType = :tokenType AND t.usedAt IS NULL")
    int invalidateActiveTokens(UUID userId, AuthTokenType tokenType, Instant now);
}
