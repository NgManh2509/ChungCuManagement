package com.chungcu.chungcu_backend.auth.entity;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.UuidGenerator;
import org.hibernate.type.SqlTypes;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

// Entity người dùng (ADMIN/TENANT), lưu CCCD đã mã hóa và trạng thái khóa/phiên đăng nhập
@Entity
@Table(name = "users")
@Getter
@Setter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class User {

    @Id
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "phone", length = 15, nullable = false, unique = true)
    private String phone;

    @Column(name = "password_hash", length = 255, nullable = false)
    private String passwordHash;

    @Column(name = "full_name", length = 100, nullable = false)
    private String fullName;

    @Column(name = "id_number_encrypted", columnDefinition = "TEXT")
    private String idNumberEncrypted;

    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "id_number_hash", length = 64, unique = true, columnDefinition = "CHAR(64)")
    private String idNumberHash;

    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "id_number_last4", length = 4, columnDefinition = "CHAR(4)")
    private String idNumberLast4;

    @Enumerated(EnumType.STRING)
    @Column(name = "role", length = 20, nullable = false)
    private UserRole role = UserRole.TENANT;

    @Column(name = "is_active", nullable = false)
    private boolean active = true;

    @Column(name = "must_change_password", nullable = false)
    private boolean mustChangePassword = true;

    @Column(name = "password_changed_at")
    private Instant passwordChangedAt;

    @Column(name = "failed_login_attempts", nullable = false)
    private short failedLoginAttempts = 0;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "token_version", nullable = false)
    private int tokenVersion = 1;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public User(String phone, String passwordHash, String fullName, UserRole role) {
        this.phone = phone;
        this.passwordHash = passwordHash;
        this.fullName = fullName;
        this.role = role;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = Instant.now();
    }

    // Kiểm tra tài khoản có đang bị khóa tạm do nhập sai mật khẩu quá số lần cho phép hay không
    public boolean isLocked(Instant now) {
        return lockedUntil != null && lockedUntil.isAfter(now);
    }

    // Ghi nhận 1 lần đăng nhập thất bại; nếu đạt ngưỡng maxAttempts thì khóa trong lockDuration
    public void recordFailedLogin(int maxAttempts, Duration lockDuration, Instant now) {
        failedLoginAttempts = (short) (failedLoginAttempts + 1);
        if (failedLoginAttempts >= maxAttempts) {
            lockedUntil = now.plus(lockDuration);
            failedLoginAttempts = 0;
        }
    }

    // Reset bộ đếm sai và cập nhật thời điểm đăng nhập gần nhất khi đăng nhập thành công
    public void recordSuccessfulLogin(Instant now) {
        failedLoginAttempts = 0;
        lockedUntil = null;
        lastLoginAt = now;
    }

    // Tăng token_version để vô hiệu hóa lập tức mọi Access Token đã phát hành trước đó
    public void incrementTokenVersion() {
        tokenVersion++;
    }
}
