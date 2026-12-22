package com.example.springsecurity.security;

import com.example.springsecurity.accounts.Account;
import com.example.springsecurity.accounts.AccountRepository;
import com.example.springsecurity.auth.tokens.LoginIdentity;
import com.example.springsecurity.auth.tokens.LoginSessionRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

// Resolve the account on each request so role changes apply to existing access tokens.
@Component
@RequiredArgsConstructor
public class AccountJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {

	private final AccountRepository accounts;
	private final LoginSessionRepository sessions;

	@Override
	@Transactional(readOnly = true)
	public AbstractAuthenticationToken convert(Jwt jwt) {
		LoginIdentity me = LoginIdentity.from(jwt);

		// make sure that the session is exists for this account and valid
		sessions.findByIdAndAccountId(me.sessionId(), me.accountId())
		        .filter(session -> session.isActiveAt(Instant.now()))
		        .orElseThrow(() -> new InvalidBearerTokenException("Invalid login"));

		Account account = accounts.findById(me.accountId())
		                          .orElseThrow(() -> new InvalidBearerTokenException("Account unavailable"));

		return new JwtAuthenticationToken(
						jwt, AccountPrincipal.authoritiesFor(account), account.getUsername()
		);
	}
}
