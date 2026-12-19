package com.example.springsecurity.auth;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class DatabaseUserDetailsService implements UserDetailsService {
	private final AccountRepository accountRepository;

	@Override
	@Transactional(readOnly = true)
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		Account account = accountRepository
						.findByUsername(username)
						.orElseThrow(() -> new UsernameNotFoundException("Account not found"));

		String[] roles = account.getRoles().stream().map(Role::name).toArray(String[]::new);

		return User
						.withUsername(account.getUsername())
						.password(account.getPasswordHash())
						.roles(roles).build();
	}
}
