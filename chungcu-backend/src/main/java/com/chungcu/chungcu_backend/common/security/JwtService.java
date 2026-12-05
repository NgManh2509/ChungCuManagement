package com.chungcu.chungcu_backend.common.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import com.chungcu.chungcu_backend.config.SecurityProperties;

// Dịch vụ phát hành Access Token (JWT ngắn hạn) và sinh/băm token ngẫu nhiên (refresh, kích hoạt, đặt lại mật khẩu)
@Service
public class JwtService {

    private static final int OPAQUE_TOKEN_BYTES = 32;

    private final JwtEncoder jwtEncoder;
    private final SecurityProperties secProps;
    private final SecureRandom secureRandom = new SecureRandom();

    // Kết quả cấp token ngẫu nhiên: rawToken trả cho client, tokenHash (64 hex) lưu vào DB
    public record IssuedOpaqueToken(String rawToken, String tokenHash, Instant expiresAt) {
    }

    public JwtService(JwtEncoder jwtEncoder, SecurityProperties props) {
        this.jwtEncoder = jwtEncoder;
        this.secProps = props;
    }

    // Ký Access Token ngắn hạn chỉ chứa claim tối thiểu (userId, role, tokenVersion, mustChangePassword)
    public String generateAccessToken(UUID userId, String role, int tokenVersion, boolean mustChangePassword) {
        if (userId == null || role == null || role.isBlank()) {
            throw new IllegalArgumentException("userId and role must not be blank");
        }
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(secProps.jwt().issuer())
                .subject(userId.toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(now.plus(secProps.jwt().accessTokenTtl()))
                .claim("role", role)
                .claim("tv", tokenVersion)
                .claim("mcp", mustChangePassword)
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    // Sinh Refresh Token mới với TTL từ cấu hình (lưu vào bảng user_sessions)
    public IssuedOpaqueToken generateRefreshToken() {
        return issueOpaqueToken(secProps.jwt().refreshTokenTtl());
    }

    // Sinh token dùng một lần với TTL tùy chỉnh (lưu vào bảng auth_tokens: kích hoạt / đặt lại mật khẩu)
    public IssuedOpaqueToken generateAuthToken(Duration ttl) {
        if (ttl == null || !ttl.isPositive()) {
            throw new IllegalArgumentException("TTL must be positive");
        }
        return issueOpaqueToken(ttl);
    }

    // Băm SHA-256 ra 64 ký tự hex chữ thường để đối chiếu refresh_token_hash / token_hash trong DB
    public String sha256Hex(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new IllegalArgumentException("Token must not be blank");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not found", e);
        }
    }

    // Sinh 32 bytes ngẫu nhiên bằng SecureRandom, mã hóa Base64URL không padding kèm mã băm SHA-256
    private IssuedOpaqueToken issueOpaqueToken(Duration lifetime) {
        byte[] bytes = new byte[OPAQUE_TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        String tokenHash = sha256Hex(rawToken);
        return new IssuedOpaqueToken(rawToken, tokenHash, Instant.now().plus(lifetime));
    }
}
