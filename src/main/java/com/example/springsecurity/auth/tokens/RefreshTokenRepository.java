package com.example.springsecurity.auth.tokens;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

	@Query("select t.session.id from RefreshToken t where t.tokenHash = :hash")
	Optional<UUID> findSessionIdByTokenHash(@Param("hash") String hash);

	@Lock(LockModeType.PESSIMISTIC_WRITE)
	Optional<RefreshToken> findLockedByTokenHashAndSession(
					String tokenHash, LoginSession session
	);
}
