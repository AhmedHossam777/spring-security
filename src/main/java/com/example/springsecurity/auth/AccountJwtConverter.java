package com.example.springsecurity.auth;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

// this class is the one that make spring knows the roles and username of the authenticated user
// because jwt subject contains only the id of that user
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