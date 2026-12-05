package com.chungcu.chungcu_backend.common.security;

import java.util.List;
import java.util.UUID;

import org.springframework.core.convert.converter.Converter;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.stereotype.Component;

// Chuyển đổi JWT đã xác thực chữ ký thành Authentication, đồng thời đối chiếu is_active & token_version trong DB
@Component
public class DbBackedJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private static final String FIND_USER_AUTH_SQL = """
            SELECT role, is_active, token_version, must_change_password
            FROM users
            WHERE id = ?
            """;

    private final JdbcClient jdbcClient;

    // Projection nội bộ chỉ hứng đúng 4 cột phục vụ kiểm tra phiên từ bảng users
    private record UserAuthState(
            String role,
            boolean active,
            int tokenVersion,
            boolean mustChangePassword) {
    }

    public DbBackedJwtAuthenticationConverter(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    // Xác thực userId/tv từ JWT với trạng thái thực tế trong DB rồi đóng gói CurrentUser + ROLE_*
    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        UUID userId;
        try {
            userId = UUID.fromString(jwt.getSubject());
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new InvalidBearerTokenException("Invalid subject", e);
        }

        Number tvClaim = jwt.getClaim("tv");
        if (tvClaim == null) {
            throw new InvalidBearerTokenException("Missing token version");
        }
        int jwtTokenVersion = tvClaim.intValue();

        UserAuthState user = jdbcClient.sql(FIND_USER_AUTH_SQL)
                .param(userId)
                .query((rs, rowNum) -> new UserAuthState(
                        rs.getString("role"),
                        rs.getBoolean("is_active"),
                        rs.getInt("token_version"),
                        rs.getBoolean("must_change_password")))
                .optional()
                .orElseThrow(() -> new InvalidBearerTokenException("User not found"));

        if (!user.active() || user.tokenVersion() != jwtTokenVersion) {
            throw new InvalidBearerTokenException("Token has been revoked or account is inactive");
        }

        CurrentUser currUser = new CurrentUser(userId, user.role(), user.tokenVersion(), user.mustChangePassword());
        List<SimpleGrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_" + user.role()));
        return new UsernamePasswordAuthenticationToken(currUser, jwt, authorities);
    }
}
