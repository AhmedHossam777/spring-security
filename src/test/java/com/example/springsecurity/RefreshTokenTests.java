package com.example.springsecurity;

import com.example.springsecurity.auth.tokens.RefreshRequest;
import com.example.springsecurity.auth.tokens.TokenPair;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;

import java.security.MessageDigest;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class RefreshTokenTests extends ApiIntegrationTest {

	@Autowired JdbcTemplate jdbc;

	@Test
	void onlyDigestsAreStoredAndRotationKeepsTheOriginalLogin() throws Exception {
		var first = loginPair(MEMBER);
		assertUnusedDigest(first);
		var deadline = deadline(first);
		var next = rotate(first);

		assertUnusedDigest(next);
		assertThat(next.sessionId()).isEqualTo(first.sessionId());
		assertThat(deadline(next)).isEqualTo(deadline);
		assertThat(next.refreshToken()).isNotEqualTo(first.refreshToken());
		var original = decoder.decode(first.accessToken());
		var renewed = decoder.decode(next.accessToken());
		assertThat(renewed.getSubject()).isEqualTo(original.getSubject());
		assertThat(renewed.getClaimAsString("sid")).isEqualTo(first.sessionId().toString());
		assertThat(renewed.getId()).isNotBlank().isNotEqualTo(original.getId());
		assertThat(next.tokenType()).isEqualTo("Bearer");
		assertThat(next.expiresIn()).isEqualTo(300);
		mvc.perform(get("/me").header("Authorization", "Bearer " + next.accessToken()))
				.andExpect(status().isOk()).andExpect(content().string("sara"));

		refresh(first.refreshToken()).andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error").value("invalid_refresh_token"));
		// M6 rejects a spent token but keeps its successor usable.
		rotate(next);
	}

	@Test
	void concurrentRefreshRequestsHaveExactlyOneWinner() throws Exception {
		var pair = loginPair(MEMBER);
		var start = new CyclicBarrier(2);
		var pool = Executors.newFixedThreadPool(2);
		Callable<Integer> attempt = () -> {
			start.await(5, TimeUnit.SECONDS);
			return refresh(pair.refreshToken()).andReturn().getResponse().getStatus();
		};
		try {
			var first = pool.submit(attempt);
			var second = pool.submit(attempt);
			assertThat(List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS)))
					.containsExactlyInAnyOrder(200, 401);
		} finally {
			pool.shutdownNow();
		}
		assertThat(jdbc.queryForObject("""
				select count(*) from refresh_tokens where session_id = ? and used_at is null
				""", Integer.class, pair.sessionId())).isEqualTo(1);
	}

	@Test
	void sessionDeadlineCapsAccessLifetimeAndOnlyExpiresThatLogin() throws Exception {
		var first = loginPair(MEMBER);
		var other = loginPair(MEMBER);
		assertThat(other.sessionId()).isNotEqualTo(first.sessionId());
		Instant soon = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(60);
		setDeadline(first, soon);
		var next = rotate(first);
		var jwt = decoder.decode(next.accessToken());
		assertThat(jwt.getExpiresAt()).isEqualTo(soon);
		assertThat(next.expiresIn()).isBetween(1L, 60L)
				.isEqualTo(ChronoUnit.SECONDS.between(jwt.getIssuedAt(), soon));

		setDeadline(next, Instant.now().minusSeconds(5));
		refresh(next.refreshToken()).andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error").value("invalid_refresh_token"));
		assertUnusedDigest(next);
		rotate(other);
	}

	@Test
	void rejectsMalformedUnknownAndMisplacedCredentials() throws Exception {
		var pair = loginPair(MEMBER);
		for (var body : List.of("{", "{}", "{\"refreshToken\":\"short\"}",
				"{\"refreshToken\":\"" + pair.refreshToken() + "\",\"username\":\"sara\"}")) {
			postJson("/auth/refresh", body).andExpect(status().isBadRequest())
					.andExpect(jsonPath("$.error").value("invalid_refresh_request"));
		}
		refresh("x".repeat(43)).andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error").value("invalid_refresh_token"));
		refresh(pair.accessToken()).andExpect(status().isBadRequest());
		mvc.perform(get("/me").header("Authorization", "Bearer " + pair.refreshToken()))
				.andExpect(status().isUnauthorized());
		rotate(pair);
	}

	private ResultActions refresh(String raw) throws Exception {
		return postJson("/auth/refresh", json.writeValueAsString(new RefreshRequest(raw)));
	}

	private TokenPair rotate(TokenPair pair) throws Exception {
		var response = refresh(pair.refreshToken()).andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", "no-store"))
				.andReturn().getResponse();
		return json.readValue(response.getContentAsString(), TokenPair.class);
	}

	private void assertUnusedDigest(TokenPair pair) throws Exception {
		var digest = MessageDigest.getInstance("SHA-256").digest(pair.refreshToken().getBytes(UTF_8));
		assertThat(jdbc.queryForList("""
				select token_hash from refresh_tokens where session_id = ? and used_at is null
				""", String.class, pair.sessionId())).containsExactly(HexFormat.of().formatHex(digest));
	}

	private Instant deadline(TokenPair pair) {
		return jdbc.queryForObject("select expires_at from login_sessions where id = ?",
				OffsetDateTime.class, pair.sessionId()).toInstant();
	}

	private void setDeadline(TokenPair pair, Instant deadline) {
		jdbc.update("update login_sessions set expires_at = ? where id = ?",
				deadline.atOffset(ZoneOffset.UTC), pair.sessionId());
	}
}
