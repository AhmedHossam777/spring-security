package com.example.springsecurity.auth.tokens;

import jakarta.persistence.*;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;

import java.time.Instant;

@Entity
@Table(name = "refresh_tokens")
public class RefreshToken {
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@Getter
	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	@JoinColumn(name = "session_id", nullable = false)
	private LoginSession session;

	@Pattern(regexp = "[0-9a-f]{64}")
	@Column(name = "token_hash", length = 64, nullable = false, unique = true)
	private String tokenHash;

	@Column(name = "used_at")
	private Instant usedAt;

	protected RefreshToken() {}

	public RefreshToken(LoginSession session, String tokenHash) {
		this.session = session;
		this.tokenHash = tokenHash;
	}

	public boolean isUsed() {
		return usedAt != null;
	}

	public void markUsed(Instant now) {
		usedAt = now;
	}
}
