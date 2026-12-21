package com.example.springsecurity.auth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;

@Configuration
public class JwtConfig {
	static final String ISSUER = "https://tasks.example.test";
	static final String AUDIENCE = "task-manager-api";

	@Bean
	AuthenticationManager passwordManager(UserDetailsService users, PasswordEncoder encoder) {
		var provider = new DaoAuthenticationProvider(users);
		provider.setPasswordEncoder(encoder);
		return new ProviderManager(provider);
	}

	@Bean
	KeyPair accessKeys(
					@Value("file:./.keys/access-public.pem") RSAPublicKey publicKey,
					@Value("file:./.keys/access-private.pem") RSAPrivateKey privateKey
	) {
		return new KeyPair(publicKey, privateKey);
	}

	@Bean
	JwtEncoder encoder(KeyPair accessKeys) {
		return NimbusJwtEncoder
						.withKeyPair((RSAPublicKey) accessKeys.getPublic(), (RSAPrivateKey) accessKeys.getPrivate())
						.algorithm(SignatureAlgorithm.RS256)
						.build();
	}

	@Bean
	JwtDecoder decoder(KeyPair accessKeys) {
		var decoder = NimbusJwtDecoder
						.withPublicKey((RSAPublicKey) accessKeys.getPublic())
						.signatureAlgorithm(SignatureAlgorithm.RS256)
						.build();

		var time = new JwtTimestampValidator(Duration.ZERO);
		time.setAllowEmptyExpiryClaim(false);
		time.setAllowEmptyNotBeforeClaim(false);

		decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(
						time,
						new JwtIssuerValidator(ISSUER),
						new JwtAudienceValidator(AUDIENCE)
		));

		return decoder;
	}
}
