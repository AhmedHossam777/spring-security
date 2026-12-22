package com.example.springsecurity.auth.tokens;

import java.time.Instant;
import java.util.UUID;

public record SessionView(UUID sessionId, boolean current, Instant expiresAt) {

	public static SessionView from(LoginSession session, UUID currentId) {
		return new SessionView(
						session.getId(),
						session.getId().equals(currentId),
						session.getExpiresAt()
		);
	}
}
