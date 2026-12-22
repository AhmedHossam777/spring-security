package com.example.springsecurity.security;

import com.example.springsecurity.accounts.Account;
import com.example.springsecurity.accounts.AccountRepository;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

// Resolve the account on each request so role changes apply to existing access tokens.
@Component
public class AccountJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {

	private final AccountRepository accounts;

	public AccountJwtConverter(AccountRepository accounts) {
		this.accounts = accounts;
	}

	@Override
	@Transactional(readOnly = true)
	public AbstractAuthenticationToken convert(Jwt jwt) {
		long id;
		try {
			id = Long.parseLong(jwt.getSubject());
		} catch (NumberFormatException ex) {
			throw new InvalidBearerTokenException("Invalid account ID");
		}

		Account account = accounts.findById(id)
		                          .orElseThrow(() -> new InvalidBearerTokenException("Account unavailable"));

		return new JwtAuthenticationToken(
						jwt, AccountPrincipal.authoritiesFor(account), account.getUsername()
		);
	}
}
