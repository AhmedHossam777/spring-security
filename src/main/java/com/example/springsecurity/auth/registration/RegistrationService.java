package com.example.springsecurity.auth.registration;

import com.example.springsecurity.accounts.Account;
import com.example.springsecurity.accounts.AccountRepository;
import com.example.springsecurity.accounts.Role;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class RegistrationService {
	private final PasswordEncoder passwordEncoder;
	private final AccountRepository accountRepository;

	@Transactional
	public RegisteredMember register(RegisterRequest registerRequest) {
		String hashedPassword = passwordEncoder.encode(registerRequest.password());
		Role initialRole = Role.MEMBER;

		Account account = new Account(registerRequest.username(), hashedPassword, initialRole);
		Account saved = accountRepository.saveAndFlush(account);
		return new RegisteredMember(saved.getUsername(), initialRole);
	}
}
