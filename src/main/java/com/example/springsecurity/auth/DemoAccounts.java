package com.example.springsecurity.auth;
import java.util.List;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;

// this class is just to add two test users
@Configuration
@Profile("demo")
public class DemoAccounts {
	@Bean
	ApplicationRunner seedAccounts(AccountRepository accounts, PasswordEncoder encoder) {
		return args -> {
			if (accounts.count() != 0) {
				System.out.println("Accounts already exist. Skipping demo setup.");
				return;
			}

			var sara = new Account("sara", encoder.encode("member-demo"), Role.MEMBER);
			var adam = new Account("adam", encoder.encode("manager-demo"), Role.MANAGER);

			accounts.saveAll(List.of(sara, adam));
			System.out.println("Demo accounts saved.");
		};
	}
}
