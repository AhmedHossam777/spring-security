package com.example.springsecurity.security;

import com.example.springsecurity.accounts.Account;
import com.example.springsecurity.accounts.AccountRepository;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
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
	public UserDetails loadUserByUsername(@NonNull String username) throws UsernameNotFoundException {
		Account account = accountRepository
						.findByUsername(username)
						.orElseThrow(() -> new UsernameNotFoundException("Account not found"));

		return new AccountPrincipal(account);
	}
}
