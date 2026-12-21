package com.example.springsecurity.auth;

import com.example.springsecurity.auth.dtos.AccessToken;
import com.example.springsecurity.auth.dtos.LoginRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class LoginService {
	private final AuthenticationManager passwords;
	private final JwtEncoder encoder;
	private final long lifetime;

	public LoginService(AuthenticationManager passwords, JwtEncoder encoder,
	                    @Value("${tasks.jwt.ttl-seconds:300}") long lifetime) {
		this.passwords = passwords;
		this.encoder = encoder;
		this.lifetime = lifetime;
	}

	public AccessToken login(LoginRequest request) {
		var attempt = UsernamePasswordAuthenticationToken.unauthenticated(
						request.username(), request.password()
		);
		var authenticated = passwords.authenticate(attempt);
		var principal = (AccountPrincipal) authenticated.getPrincipal();

		Instant now = Instant.now();
		var claims = JwtClaimsSet.builder()
		                         .issuer(JwtConfig.ISSUER)
		                         .subject(Long.toString(principal.accountId()))
		                         .audience(List.of(JwtConfig.AUDIENCE))
		                         .issuedAt(now)
		                         .notBefore(now)
		                         .expiresAt(now.plusSeconds(lifetime))
		                         .id(UUID.randomUUID().toString())
		                         .build();

		String token = encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
		return new AccessToken(token, "Bearer", lifetime);
	}
}
