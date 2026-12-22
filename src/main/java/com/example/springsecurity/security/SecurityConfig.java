package com.example.springsecurity.security;

import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

	@Bean
	PasswordEncoder passwordEncoder() {
		return PasswordEncoderFactories.createDelegatingPasswordEncoder();
	}

	@Bean
	AuthenticationManager passwordManager(UserDetailsService users, PasswordEncoder encoder) {
		var provider = new DaoAuthenticationProvider(users);
		provider.setPasswordEncoder(encoder);
		return new ProviderManager(provider);
	}

	@Bean
	SecurityFilterChain api(HttpSecurity http, AccountJwtConverter converter) throws Exception {
		return http
						.csrf(csrf -> csrf.disable())
						.authorizeHttpRequests(rules -> rules
										.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
										.requestMatchers(HttpMethod.POST,
														"/auth/register", "/auth/login", "/auth/refresh").permitAll()
										.requestMatchers(HttpMethod.GET, "/hello").permitAll()
										.requestMatchers(HttpMethod.GET, "/me").authenticated()
										.requestMatchers(HttpMethod.GET,
														"/tasks/unassigned", "/tasks/mine", "/tasks/{id}").authenticated()
										.requestMatchers(HttpMethod.POST,
														"/tasks", "/tasks/{id}/assign", "/tasks/{id}/complete").authenticated()
										.requestMatchers(HttpMethod.GET, "/users").authenticated()
										.requestMatchers(HttpMethod.PUT, "/users/{id}/roles/manager").authenticated()
										.requestMatchers(HttpMethod.DELETE, "/users/{id}/roles/manager").authenticated()
										.requestMatchers(HttpMethod.GET, "/auth/sessions").authenticated()
										.requestMatchers(HttpMethod.DELETE, "/auth/sessions/{id}").authenticated()
										.requestMatchers(HttpMethod.POST, "/auth/logout", "/auth/logout-all").authenticated()
										.anyRequest().denyAll()
						)
						.logout(logout -> logout.disable())
						.oauth2ResourceServer(resource -> resource
										.jwt(jwt -> jwt.jwtAuthenticationConverter(converter))
						)
						.sessionManagement(sessions -> sessions
										.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
						)
						.build();
	}
}
