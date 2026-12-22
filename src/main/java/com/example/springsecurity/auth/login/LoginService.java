package com.example.springsecurity.auth.login;

import com.example.springsecurity.auth.tokens.TokenPair;
import com.example.springsecurity.auth.tokens.TokenService;
import com.example.springsecurity.security.AccountPrincipal;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class LoginService {
	private final AuthenticationManager passwords;
	private final TokenService tokenService;

	public TokenPair login(LoginRequest request) {
		var attempt = UsernamePasswordAuthenticationToken.unauthenticated(
						request.username(), request.password()
		);
		var authenticated = passwords.authenticate(attempt);
		var principal = (AccountPrincipal) authenticated.getPrincipal();

		return tokenService.open(principal.accountId());
	}
}
