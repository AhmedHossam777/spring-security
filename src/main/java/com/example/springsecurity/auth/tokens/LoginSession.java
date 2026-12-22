package com.example.springsecurity.auth.tokens;

import jakarta.persistence.*;
import lombok.Getter;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "login_sessions")
public class LoginSession {
	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	@Getter
	private UUID id;

	@Column(name = "account_id", nullable = false)
	@Getter
	private Long accountId;

	@Column(name = "expires_at", nullable = false)
	@Getter
	private Instant expiresAt;

	@Column(name = "revoked_at")
	private Instant revokedAt;

	protected LoginSession() {}

	public LoginSession(Long accountId, Instant expiresAt) {
		this.accountId = accountId;
		this.expiresAt = expiresAt;
	}

	public boolean isRevoked() {
		return revokedAt != null;
	}

	public void revoke(Instant now) {
		if (!isRevoked()) {
			revokedAt = now;
		}
	}

	public boolean isActiveAt(Instant now) {
		return !isRevoked() && now.isBefore(expiresAt);
	}
}
