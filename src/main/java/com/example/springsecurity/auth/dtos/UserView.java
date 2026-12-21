package com.example.springsecurity.auth.dtos;

import com.example.springsecurity.auth.Account;
import com.example.springsecurity.auth.Role;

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
