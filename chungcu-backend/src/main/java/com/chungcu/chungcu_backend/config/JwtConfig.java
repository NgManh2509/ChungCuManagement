package com.chungcu.chungcu_backend.config;

import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import com.nimbusds.jose.jwk.source.ImmutableSecret;

// Cấu hình cặp bean JwtDecoder (xác thực JWT) và JwtEncoder (ký JWT) bằng thuật toán HS256
@Configuration
public class JwtConfig {

    private static final String HMAC_SHA256 = "HmacSHA256";

    // Xác thực chữ ký, thời hạn exp/nbf, header typ và issuer cho mọi request mang Bearer token
    @Bean
    public JwtDecoder jwtDecoder(SecurityProperties props) {
        SecretKey key = buildKey(props);
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(key)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(props.jwt().issuer()));
        return decoder;
    }

    // Ký phát hành Access Token bằng khóa đối xứng HS256
    @Bean
    public JwtEncoder jwtEncoder(SecurityProperties props) {
        SecretKey key = buildKey(props);
        return new NimbusJwtEncoder(new ImmutableSecret<>(key));
    }

    // Giải mã JWT_SECRET (Base64) thành SecretKey cho thuật toán HmacSHA256
    private SecretKey buildKey(SecurityProperties props) {
        byte[] keyBytes = Base64.getDecoder().decode(props.jwt().secret());
        return new SecretKeySpec(keyBytes, HMAC_SHA256);
    }
}
