package com.chungcu.chungcu_backend.common.web;

import org.springframework.http.HttpStatus;

// Exception nghiệp vụ chuẩn mang theo HttpStatus và mã lỗi ổn định cho Frontend xử lý
public class AppException extends RuntimeException {

    private final HttpStatus status;
    private final String errorCode;

    public AppException(HttpStatus status, String errorCode, String message) {
        super(message);
        this.status = status;
        this.errorCode = errorCode;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getErrorCode() {
        return errorCode;
    }

    // Các hàm factory tiện dụng giúp Service viết ngắn gọn, dễ đọc
    public static AppException badRequest(String code, String message) {
        return new AppException(HttpStatus.BAD_REQUEST, code, message);
    }

    public static AppException unauthorized(String code, String message) {
        return new AppException(HttpStatus.UNAUTHORIZED, code, message);
    }

    public static AppException forbidden(String code, String message) {
        return new AppException(HttpStatus.FORBIDDEN, code, message);
    }

    public static AppException notFound(String code, String message) {
        return new AppException(HttpStatus.NOT_FOUND, code, message);
    }

    public static AppException conflict(String code, String message) {
        return new AppException(HttpStatus.CONFLICT, code, message);
    }

    public static AppException tooManyRequests(String code, String message) {
        return new AppException(HttpStatus.TOO_MANY_REQUESTS, code, message);
    }
}