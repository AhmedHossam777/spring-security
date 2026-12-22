package com.example.springsecurity.auth.tokens;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

import java.util.UUID;

public record LoginIdentity(long accountId, UUID sessionId) {
	public static LoginIdentity from(Jwt jwt) {
		if (!(jwt.getClaims().get("sid") instanceof String sid)) {
			throw new InvalidBearerTokenException("Invalid login");
		}

		try {
			long accountId = Long.parseLong(jwt.getSubject());
			UUID sessionId = UUID.fromString(sid);

			if (!sessionId.toString().equals(sid)) {
				throw new InvalidBearerTokenException("Invalid login");
			}
			return new LoginIdentity(accountId, sessionId);
		} catch (IllegalArgumentException ex) {
			throw new InvalidBearerTokenException("Invalid login");
		}
	}
}
