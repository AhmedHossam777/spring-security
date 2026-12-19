package com.example.springsecurity;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

	@Bean
	PasswordEncoder passwordEncoder() {
		return PasswordEncoderFactories.createDelegatingPasswordEncoder();
	}

	@Bean
	UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
		var Sara = User
						.withUsername("Sara")
						.password(passwordEncoder.encode("member-demo"))
						.roles("MEMBER").build();

		var Adam = User
						.withUsername("Adam")
						.password(passwordEncoder.encode("manager-demo"))
						.roles("MANAGER").build();

		return new InMemoryUserDetailsManager(Sara, Adam);
	}

	@Bean
	SecurityFilterChain api(HttpSecurity http) throws Exception {
		return http
						.authorizeHttpRequests(rules -> rules
										.requestMatchers(HttpMethod.GET, "/hello").permitAll()
										.requestMatchers(HttpMethod.GET, "/me").authenticated()
										.requestMatchers(HttpMethod.GET, "/tasks/unassigned").hasRole("MANAGER")
										.anyRequest().denyAll()
						)
						.httpBasic(Customizer.withDefaults())
						.sessionManagement(sessions -> sessions
										.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
						)
						.build();
	}

}
