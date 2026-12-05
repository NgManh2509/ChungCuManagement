package com.chungcu.chungcu_backend.common.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

import com.chungcu.chungcu_backend.config.SecurityProperties;

// Dịch vụ bảo vệ dữ liệu định danh cá nhân (CCCD/CMND): mã hóa AES-256-GCM và băm HMAC-SHA256
@Service
public class PiiCryptoService {

    private static final String AES_GCM = "AES/GCM/NoPadding";
    private static final String HMAC_ALGO = "HmacSHA256";
    private static final int IV_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;

    private final SecretKeySpec secretKeySpec;
    private final SecretKeySpec hmacKey;
    private final SecureRandom secureRandom = new SecureRandom();

    // Kết quả bảo vệ CCCD gồm đủ 3 cột đồng bộ lưu DB (encrypted, hash tra cứu, 4 số cuối hiển thị mask)
    public record ProtectedPii(String encrypted, String hash, String last4) {
    }

    // Khởi tạo sẵn khóa AES-256 và HMAC-SHA256 một lần từ cấu hình bảo mật
    public PiiCryptoService(SecurityProperties props) {
        byte[] aesKeyBytes = Base64.getDecoder().decode(props.piiEncryptionKey());
        byte[] hmacKeyBytes = HexFormat.of().parseHex(props.piiHmacPepper());
        this.secretKeySpec = new SecretKeySpec(aesKeyBytes, "AES");
        this.hmacKey = new SecretKeySpec(hmacKeyBytes, HMAC_ALGO);
    }

    // Chuẩn hóa và sinh trọn bộ dữ liệu CCCD bảo mật khi tạo mới hoặc cập nhật khách thuê
    public ProtectedPii protect(String rawIdNumber) {
        String normalized = normalize(rawIdNumber);
        return new ProtectedPii(
                encrypt(normalized),
                computeHmac(normalized),
                extractLast4(normalized));
    }

    // Tạo mã băm HMAC-SHA256 cố định từ CCCD đầu vào để tra cứu hoặc kiểm tra trùng lặp UNIQUE
    public String hashForLookup(String rawIdNumber) {
        String normalized = normalize(rawIdNumber);
        return computeHmac(normalized);
    }

    // Giải mã CCCD gốc từ chuỗi Base64 (IV + ciphertext + GCM tag) khi Admin cần xem đầy đủ
    public String decrypt(String encryptedBase64) {
        if (encryptedBase64 == null || encryptedBase64.isBlank()) {
            throw new IllegalArgumentException("Encrypted PII must not be blank");
        }
        byte[] combined = Base64.getDecoder().decode(encryptedBase64);
        if (combined.length <= IV_LENGTH + GCM_TAG_BYTES) {
            throw new IllegalArgumentException("Encrypted PII payload is malformed");
        }

        byte[] iv = Arrays.copyOfRange(combined, 0, IV_LENGTH);
        byte[] cipherText = Arrays.copyOfRange(combined, IV_LENGTH, combined.length);

        try {
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plainBytes = cipher.doFinal(cipherText);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to decrypt PII data", e);
        }
    }

    // Chuẩn hóa chuỗi CCCD/CMND (bỏ khoảng trắng, dấu gạch) và kiểm tra đúng 9 hoặc 12 chữ số
    private String normalize(String rawIdNumber) {
        if (rawIdNumber == null || rawIdNumber.isBlank()) {
            throw new IllegalArgumentException("ID number must not be blank");
        }
        String cleaned = rawIdNumber.replaceAll("[\\s-]+", "");
        if (!cleaned.matches("^[0-9]{9}$|^[0-9]{12}$")) {
            throw new IllegalArgumentException("Invalid ID number format (expected 9 or 12 digits)");
        }
        return cleaned;
    }

    // Mã hóa AES-256-GCM với IV ngẫu nhiên 12 bytes mới mỗi lần gọi, trả về Base64(IV || ciphertext)
    private String encrypt(String normalized) {
        byte[] iv = new byte[IV_LENGTH];
        secureRandom.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM);
            cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] cipherText = cipher.doFinal(normalized.getBytes(StandardCharsets.UTF_8));
            byte[] combined = ByteBuffer.allocate(iv.length + cipherText.length)
                    .put(iv)
                    .put(cipherText)
                    .array();
            return Base64.getEncoder().encodeToString(combined);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to encrypt PII data", e);
        }
    }

    // Tính mã băm HMAC-SHA256 kèm pepper bí mật, xuất chuỗi hex 64 ký tự chữ thường khớp constraint DB
    private String computeHmac(String normalized) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(hmacKey);
            byte[] digest = mac.doFinal(normalized.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to hash PII data", e);
        }
    }

    // Trích 4 chữ số cuối CCCD để hiển thị che bớt trên giao diện (VD: ********1234)
    private String extractLast4(String normalized) {
        return normalized.substring(normalized.length() - 4);
    }
}
