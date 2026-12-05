package com.chungcu.chungcu_backend.config;

import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;

// Nhóm cấu hình bảo mật app.security.* (fail-fast khi thiếu biến hoặc khóa không đủ độ mạnh)
@Validated
@ConfigurationProperties(prefix = "app.security")
public record SecurityProperties(
        @NotBlank String piiEncryptionKey,
        @NotBlank String piiHmacPepper,
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull Lockout lockout,
        @Valid @NotNull Cors cors) {

    // Kiểm tra độ dài khóa AES-256 (32 bytes) và HMAC pepper (>= 32 bytes hex) ngay lúc khởi động
    public SecurityProperties {
        if (piiEncryptionKey != null && !piiEncryptionKey.isBlank()) {
            byte[] aesKey = Base64.getDecoder().decode(piiEncryptionKey);
            if (aesKey.length != 32) {
                throw new IllegalArgumentException(
                        "app.security.pii-encryption-key must decode to exactly 32 bytes (AES-256)");
            }
        }

        if (piiHmacPepper != null && !piiHmacPepper.isBlank()) {
            byte[] pepper = HexFormat.of().parseHex(piiHmacPepper);
            if (pepper.length < 32) {
                throw new IllegalArgumentException(
                        "app.security.pii-hmac-pepper must be at least 32 bytes (64 hex chars)");
            }
        }
    }

    // Cấu hình JWT: khóa ký HS256 (>= 32 bytes), issuer và thời hạn access/refresh token
    public record Jwt(
            @NotBlank String secret,
            @NotBlank String issuer,
            @NotNull Duration accessTokenTtl,
            @NotNull Duration refreshTokenTtl) {

        public Jwt {
            if (secret != null && !secret.isBlank()) {
                byte[] secretBytes = Base64.getDecoder().decode(secret);
                if (secretBytes.length < 32) {
                    throw new IllegalArgumentException(
                            "app.security.jwt.secret must decode to at least 32 bytes for HS256");
                }
            }

            if (accessTokenTtl != null && !accessTokenTtl.isPositive()) {
                throw new IllegalArgumentException("app.security.jwt.access-token-ttl must be positive");
            }

            if (refreshTokenTtl != null && !refreshTokenTtl.isPositive()) {
                throw new IllegalArgumentException("app.security.jwt.refresh-token-ttl must be positive");
            }

            if (accessTokenTtl != null && refreshTokenTtl != null
                    && !refreshTokenTtl.minus(accessTokenTtl).isPositive()) {
                throw new IllegalArgumentException(
                        "app.security.jwt.refresh-token-ttl must be greater than access-token-ttl");
            }
        }
    }

    // Cấu hình khóa tạm tài khoản chống brute-force đăng nhập
    public record Lockout(
            @Min(1) int maxFailedAttempts,
            @NotNull Duration lockDuration) {

        public Lockout {
            if (lockDuration != null && !lockDuration.isPositive()) {
                throw new IllegalArgumentException("app.security.lockout.lock-duration must be positive");
            }
        }
    }

    // Danh sách origin CORS hợp lệ (khóa bất biến tránh bị sửa ở runtime)
    public record Cors(@NotEmpty List<String> allowedOrigins) {

        public Cors {
            if (allowedOrigins != null) {
                allowedOrigins = List.copyOf(allowedOrigins);
            }
        }
    }
}
