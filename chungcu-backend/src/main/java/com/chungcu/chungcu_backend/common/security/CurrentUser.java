package com.chungcu.chungcu_backend.common.security;

import java.util.UUID;

// Principal thống nhất lưu trong SecurityContext cho mọi request đã đăng nhập
public record CurrentUser(
        UUID userId,
        String role,
        int tokenVersion,
        boolean mustChangePassword) {

    // Kiểm tra nhanh quyền quản trị viên
    public boolean isAdmin() {
        return "ADMIN".equals(role);
    }
}
