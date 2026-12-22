package com.example.springsecurity.auth.login;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;

import java.nio.charset.StandardCharsets;

public record LoginRequest(@NotBlank String username, @NotBlank String password) {

	@AssertTrue
	public boolean isPasswordWithinLimit() {
		return password != null && password.getBytes(StandardCharsets.UTF_8).length <= 72;
	}

	@Override
	public String toString() {
		return "LoginRequest[redacted]";
	}
}
