package com.example.springsecurity.auth.tokens;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

public record RefreshRequest(
				@NotNull @Pattern(regexp = "[A-Za-z0-9_-]{43}") String refreshToken
) {
	@Override
	public String toString() {
		return "RefreshRequest[redacted]";
	}
}
