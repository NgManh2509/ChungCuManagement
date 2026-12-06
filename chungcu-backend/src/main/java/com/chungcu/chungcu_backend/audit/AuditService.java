package com.chungcu.chungcu_backend.audit;

import java.net.InetAddress;
import java.util.Map;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

// Dịch vụ ghi nhật ký bảo mật & tài chính trong transaction độc lập (REQUIRES_NEW)
@Service
public class AuditService {

    private final AuditLogRepository auditLogRepository;

    public AuditService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            UUID actorId, String actorRole, String action,
            String entityType, UUID entityId,
            Map<String, Object> oldValues, Map<String, Object> newValues,
            InetAddress ipAddress, String userAgent) {
        AuditLog auditLog = new AuditLog(
                actorId,
                actorRole,
                action,
                entityType,
                entityId,
                oldValues,
                newValues,
                ipAddress,
                userAgent);
        auditLogRepository.save(auditLog);
    }
}