package com.chungcu.chungcu_backend.config;

import java.sql.PreparedStatement;

import org.hibernate.Session;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import com.chungcu.chungcu_backend.common.security.CurrentUser;

import jakarta.persistence.EntityManagerFactory;

// Tự động thiết lập ngữ cảnh PostgreSQL Row-Level Security (SET LOCAL) ngay khi mỗi JPA transaction bắt đầu
@Configuration
public class PersistenceConfig {

    private static final String SET_RLS_CONTEXT_SQL =
            "SELECT set_config('app.current_user_id', ?, true), set_config('app.current_user_role', ?, true)";

    // Ghi đè JpaTransactionManager.doBegin để gắn userId và role vào đúng JDBC connection của transaction hiện tại
    @Bean
    @Primary
    public PlatformTransactionManager transactionManager(EntityManagerFactory emf) {
        return new JpaTransactionManager(emf) {
            @Override
            protected void doBegin(Object transaction, TransactionDefinition definition) {
                super.doBegin(transaction, definition);

                Authentication auth = SecurityContextHolder.getContext().getAuthentication();
                if (auth == null || !(auth.getPrincipal() instanceof CurrentUser user)) {
                    return;
                }

                EntityManagerHolder holder = (EntityManagerHolder) TransactionSynchronizationManager
                        .getResource(obtainEntityManagerFactory());
                if (holder == null || holder.getEntityManager() == null) {
                    return;
                }

                holder.getEntityManager().unwrap(Session.class).doWork(conn -> {
                    try (PreparedStatement ps = conn.prepareStatement(SET_RLS_CONTEXT_SQL)) {
                        ps.setString(1, user.userId().toString());
                        ps.setString(2, user.role());
                        ps.execute();
                    }
                });
            }
        };
    }
}
