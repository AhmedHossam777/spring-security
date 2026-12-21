package com.example.springsecurity.auth.dtos;

public record AccessToken(String accessToken, String tokenType, long expiresIn) {
	@Override
	public String toString() {
		return "AccessToken[redacted]";
	}
}