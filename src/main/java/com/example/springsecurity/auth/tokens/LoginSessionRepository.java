package com.example.springsecurity.auth.tokens;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface LoginSessionRepository extends JpaRepository<LoginSession, UUID> {
	@Lock(LockModeType.PESSIMISTIC_WRITE)
	Optional<LoginSession> findLockedById(UUID id);

	Optional<LoginSession> findByIdAndAccountId(UUID id, Long accountId);

	@Query("""
        select s from LoginSession s
        where s.accountId = :owner
          and s.revokedAt is null
          and s.expiresAt > :now
        order by s.expiresAt desc, s.id
        """)
	List<LoginSession> findActive(@Param("owner") long owner,
	                              @Param("now") Instant now);

	@Modifying
	@Query("""
        update LoginSession s set s.revokedAt = :now
        where s.accountId = :owner
          and s.revokedAt is null
          and s.expiresAt > :now
        """)
	int revokeAllActive(@Param("owner") long owner, @Param("now") Instant now);
}
