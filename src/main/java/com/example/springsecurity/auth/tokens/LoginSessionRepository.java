package com.example.springsecurity.auth.tokens;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.util.Optional;
import java.util.UUID;

public interface LoginSessionRepository extends JpaRepository<LoginSession, UUID> {
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	Optional<LoginSession> findLockedById(UUID id);
}
