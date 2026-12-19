package com.example.springsecurity.auth;

import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

	@Bean
	PasswordEncoder passwordEncoder() {
		return PasswordEncoderFactories.createDelegatingPasswordEncoder();
	}

	@Bean
	SecurityFilterChain api(HttpSecurity http) throws Exception {
		return http
						.authorizeHttpRequests(rules -> rules
										.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
										.requestMatchers(HttpMethod.GET, "/auth/csrf").permitAll()
										.requestMatchers(HttpMethod.POST, "/auth/register").permitAll()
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
