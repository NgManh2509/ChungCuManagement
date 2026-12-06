package com.chungcu.chungcu_backend.auth.entity;

// Loại token dùng một lần (khớp constraint check_auth_tokens_type)
public enum AuthTokenType {
    ACCOUNT_ACTIVATION,
    PASSWORD_RESET
}
