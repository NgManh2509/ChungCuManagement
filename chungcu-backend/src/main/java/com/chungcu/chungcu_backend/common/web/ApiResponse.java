package com.chungcu.chungcu_backend.common.web;

import java.time.Instant;
import java.util.Map;

// Khuôn JSON phản hồi thống nhất cho toàn bộ REST API (field null tự ẩn nhờ cấu hình Jackson)
public record ApiResponse<T>(
        String code,
        String message,
        T data,
        Map<String, String> errors,
        Instant timestamp) {

    // Tạo response thành công kèm dữ liệu
    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>("OK", "Success", data, null, Instant.now());
    }

    // Tạo response thành công kèm thông điệp tùy chỉnh (VD: đổi mật khẩu / đăng
    // xuất thành công)
    public static <T> ApiResponse<T> ok(String message, T data) {
        return new ApiResponse<>("OK", message, data, null, Instant.now());
    }

    // Tạo response lỗi chung không kèm chi tiết từng field
    public static ApiResponse<Void> error(String code, String message) {
        return new ApiResponse<>(code, message, null, null, Instant.now());
    }

    // Tạo response lỗi validation kèm map <tên field, lý do lỗi>
    public static ApiResponse<Void> validationError(Map<String, String> fieldErrors) {
        return new ApiResponse<>("VALIDATION_ERROR", "Invalid request data", null, fieldErrors, Instant.now());
    }
}