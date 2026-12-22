package com.example.springsecurity.auth.tokens;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@PreAuthorize("isAuthenticated()")
public class SessionService {

	private final LoginSessionRepository sessions;

	public SessionService(LoginSessionRepository sessions) {
		this.sessions = sessions;
	}

	@Transactional(readOnly = true)
	public List<SessionView> list(Jwt jwt) {
		LoginIdentity me = LoginIdentity.from(jwt);
		return sessions.findActive(me.accountId(), Instant.now())
		               .stream()
		               .map(session -> SessionView.from(session, me.sessionId()))
		               .toList();
	}

	// this revoke the current session
	@Transactional
	public void logout(Jwt jwt) {
		LoginIdentity me = LoginIdentity.from(jwt);
		revokeOwned(me.accountId(), me.sessionId());
	}

	// this revoke a session that this current user owned
	@Transactional
	public void revoke(Jwt jwt, UUID targetId) {
		LoginIdentity me = LoginIdentity.from(jwt);
		revokeOwned(me.accountId(), targetId);
	}

	private void revokeOwned(long accountId, UUID targetId) {
		LoginSession target = sessions.findByIdAndAccountId(targetId, accountId)
		                              .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

		Instant now = Instant.now();
		if (!target.isActiveAt(now)) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND);
		}
		target.revoke(now);
	}

	@Transactional
	public void logoutAll(Jwt jwt) {
		LoginIdentity me = LoginIdentity.from(jwt);
		sessions.revokeAllActive(me.accountId(), Instant.now());
	}
}