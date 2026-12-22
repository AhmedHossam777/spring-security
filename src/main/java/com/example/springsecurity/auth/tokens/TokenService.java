package com.example.springsecurity.auth.tokens;

import com.example.springsecurity.security.AccessTokenIssuer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

@Service
public class TokenService {
	private final LoginSessionRepository sessions;
	private final RefreshTokenRepository refreshTokens;
	private final RefreshSecrets secrets;
	private final AccessTokenIssuer accessTokens;
	private final long accessSeconds;
	private final long sessionSeconds;

	public TokenService(LoginSessionRepository sessions,
	                    RefreshTokenRepository refreshTokens,
	                    RefreshSecrets secrets,
	                    AccessTokenIssuer accessTokens,
	                    @Value("${tasks.jwt.ttl-seconds:300}") long accessSeconds,
	                    @Value("${tasks.session.ttl-seconds:604800}") long sessionSeconds) {
		if (accessSeconds <= 0 || sessionSeconds <= 0) {
			throw new IllegalArgumentException("Token lifetimes must be positive");
		}
		this.sessions = sessions;
		this.refreshTokens = refreshTokens;
		this.secrets = secrets;
		this.accessTokens = accessTokens;
		this.accessSeconds = accessSeconds;
		this.sessionSeconds = sessionSeconds;
	}

	@Transactional
	public TokenPair open(long accountId) {
		Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
		LoginSession session = sessions.save(new LoginSession(accountId, now.plusSeconds(sessionSeconds)));
		return issuePair(session, now);
	}

	@Transactional(isolation = Isolation.READ_COMMITTED)
	public Optional<TokenPair> rotate(String raw) {
		String hash = secrets.hash(raw);
		Optional<LoginSession> login = refreshTokens.findSessionIdByTokenHash(hash)
		                                            .flatMap(sessions::findLockedById);

		if (login.isEmpty()) {
			return Optional.empty();
		}

		LoginSession session = login.get();
		Optional<RefreshToken> match =
						refreshTokens.findLockedByTokenHashAndSession(hash, session);

		if (match.isEmpty()) {
			return Optional.empty();
		}

		RefreshToken current = match.get();
		Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

		if (session.isRevoked() || !now.isBefore(session.getExpiresAt())) {
			return Optional.empty();
		}

		if (current.isUsed()) {
			session.revoke(now);
			return Optional.empty();
		}

		current.markUsed(now);
		return Optional.of(issuePair(session, now));
	}

	private TokenPair issuePair(LoginSession session, Instant now) {
		long remaining = Duration.between(now, session.getExpiresAt()).getSeconds();
		long lifetime = Math.min(accessSeconds, remaining);
		String access = accessTokens.issue(session.getAccountId(), session.getId(), now, now.plusSeconds(lifetime));
		String rawRefreshToken = secrets.generate();
		refreshTokens.save(new RefreshToken(session, secrets.hash(rawRefreshToken)));

		return new TokenPair(access, "Bearer", lifetime, rawRefreshToken, session.getId());
	}
}
