package com.example.springsecurity.accounts.roles;

import com.example.springsecurity.accounts.Account;
import com.example.springsecurity.accounts.Role;

import java.util.List;

public record UserView(long id, String username, List<String> roles) {

	public static UserView from(Account account) {
		List<String> names = account.getRoles().stream()
		                            .map(Role::name)
		                            .sorted()
		                            .toList();

		return new UserView(account.getId(), account.getUsername(), names);
	}
}
