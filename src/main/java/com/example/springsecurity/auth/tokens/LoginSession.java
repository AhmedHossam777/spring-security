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

	protected LoginSession() {}

	public LoginSession(Long accountId, Instant expiresAt) {
		this.accountId = accountId;
		this.expiresAt = expiresAt;
	}
}
