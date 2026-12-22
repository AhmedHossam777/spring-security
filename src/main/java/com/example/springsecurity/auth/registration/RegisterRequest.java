package com.example.springsecurity.auth.registration;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import java.nio.charset.StandardCharsets;

public record RegisterRequest(
				@NotBlank
				@Pattern(regexp = "[a-z][a-z0-9_]{2,49}")
				String username,

				@NotBlank
				String password
) {
	// custom validation for password
	@AssertTrue
	public boolean isPasswordLengthValid() {
		if (password == null) {
			return false;
		}
		return password.codePointCount(0, password.length()) >= 15
						&& password.getBytes(StandardCharsets.UTF_8).length <= 72;
	}

	@Override
	public String toString() {
		return "RegisterRequest[redacted]";
	}
}
