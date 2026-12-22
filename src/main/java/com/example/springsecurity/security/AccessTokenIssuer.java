package com.example.springsecurity.security;

import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class AccessTokenIssuer {
	private final JwtEncoder encoder;

	public String issue(long accountId, UUID sessionId, Instant issuedAt, Instant expiresAt) {
		var claims = JwtClaimsSet.builder()
				.issuer(JwtConfig.ISSUER)
				.audience(List.of(JwtConfig.AUDIENCE))
				.subject(Long.toString(accountId))
				.claim("sid", sessionId.toString())
				.id(UUID.randomUUID().toString())
				.issuedAt(issuedAt)
				.notBefore(issuedAt)
				.expiresAt(expiresAt)
				.build();
		return encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
	}
}
