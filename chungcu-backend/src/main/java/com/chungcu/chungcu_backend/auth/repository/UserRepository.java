package com.chungcu.chungcu_backend.auth.repository;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import com.chungcu.chungcu_backend.auth.entity.User;

// Repository truy vấn bảng users theo SĐT và mã băm HMAC CCCD
public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByPhone(String phone);

    Optional<User> findByIdNumberHash(String idNumberHash);

    boolean existsByPhone(String phone);

    boolean existsByIdNumberHash(String idNumberHash);
}
