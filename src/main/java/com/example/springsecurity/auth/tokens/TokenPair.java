package com.example.springsecurity.auth.tokens;

import java.util.UUID;

public record TokenPair(String accessToken, String tokenType, long expiresIn,
                        String refreshToken, UUID sessionId) {

	@Override
	public String toString() {
		return "TokenPair[redacted]";
	}
}
