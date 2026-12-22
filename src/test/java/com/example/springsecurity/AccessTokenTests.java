package com.example.springsecurity;

import com.example.springsecurity.accounts.AccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AccessTokenTests extends ApiIntegrationTest {

	@Autowired JwtEncoder encoder;
	@Autowired AccountRepository accounts;

	@Test
	void loginIssuesAnAccessTokenForTheAccountAndLoginSession() throws Exception {
		var token = loginPair(MEMBER);
		assertThat(token.tokenType()).isEqualTo("Bearer");
		assertThat(token.expiresIn()).isEqualTo(300);
		assertThat(token.accessToken()).isNotBlank();
		assertThat(token.refreshToken()).matches("[A-Za-z0-9_-]{43}");
		assertThat(token.sessionId()).isNotNull();
		var jwt = decoder.decode(token.accessToken());
		var account = accounts.findByUsername("sara").orElseThrow();
		assertThat(jwt.getSubject()).isEqualTo(Long.toString(account.getId()));
		assertThat(jwt.getHeaders().get("alg")).isEqualTo("RS256");
		assertThat(jwt.getIssuer()).hasToString("https://tasks.example.test");
		assertThat(jwt.getAudience()).containsExactly("task-manager-api");
		assertThat(jwt.getClaimAsString("sid")).isEqualTo(token.sessionId().toString());
		assertThat(jwt.getId()).isNotBlank();
		assertThat(jwt.getIssuedAt()).isNotNull();
		assertThat(jwt.getNotBefore()).isEqualTo(jwt.getIssuedAt());
		assertThat(jwt.getExpiresAt()).isEqualTo(jwt.getIssuedAt().plusSeconds(token.expiresIn()));
	}

	@Test
	void rejectsTokensSignedWithAnotherKey() throws Exception {
		var otherKeys = accessKeys();
		var otherEncoder = NimbusJwtEncoder
				.withKeyPair((RSAPublicKey) otherKeys.getPublic(), (RSAPrivateKey) otherKeys.getPrivate())
				.algorithm(SignatureAlgorithm.RS256)
				.build();
		assertUnauthorized(otherEncoder, loginClaims());
	}

	@Test
	void rejectsWrongIssuerAudienceAndInvalidSubject() throws Exception {
		var claims = loginClaims();
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).issuer("https://other.example.test").build());
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).audience(List.of("other-api")).build());
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).subject("invalid").build());
	}

	@Test
	void requiresBothTimeBoundsAndEnforcesThemWithoutGracePeriod() throws Exception {
		var claims = loginClaims();
		var now = Instant.now();
		assertUnauthorized(encoder, JwtClaimsSet.from(claims)
				.issuedAt(now.minusSeconds(301)).notBefore(now.minusSeconds(301)).expiresAt(now.minusSeconds(1))
				.build());
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).notBefore(now.plusSeconds(30)).build());
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).claims(c -> c.remove("exp")).build());
		assertUnauthorized(encoder, JwtClaimsSet.from(claims).claims(c -> c.remove("nbf")).build());
	}

	private JwtClaimsSet loginClaims() throws Exception {
		var pair = loginPair(MEMBER);
		var jwt = decoder.decode(pair.accessToken());
		return JwtClaimsSet.builder().claims(c -> c.putAll(jwt.getClaims())).build();
	}

	private void assertUnauthorized(JwtEncoder signer, JwtClaimsSet claims) throws Exception {
		String token = signer.encode(JwtEncoderParameters.from(claims)).getTokenValue();
		mvc.perform(get("/me").header("Authorization", "Bearer " + token))
				.andExpect(status().isUnauthorized());
	}
}
