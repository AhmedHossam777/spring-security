package com.example.springsecurity.auth.tokens;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	Optional<RefreshToken> findLockedByTokenHash(String tokenHash);
}
