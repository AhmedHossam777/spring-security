package com.example.springsecurity.auth;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.List;

public class AccountPrincipal extends User {
	private final long accountId;
	public AccountPrincipal(Account  account){
		super(account.getUsername(), account.getPasswordHash(), authoritiesFor(account));
		this.accountId = account.getId();
	}

	public long accountId() {
		return accountId;
	}

	public static List<SimpleGrantedAuthority> authoritiesFor(Account account) {
		return account.getRoles().stream()
		              .map(role -> new SimpleGrantedAuthority("ROLE_" + role.name()))
		              .toList();
	}
}
