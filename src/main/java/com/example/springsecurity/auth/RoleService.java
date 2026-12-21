package com.example.springsecurity.auth;

import com.example.springsecurity.auth.dtos.UserView;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
@PreAuthorize("hasRole('MANAGER')")
@RequiredArgsConstructor
public class RoleService {

	private final AccountRepository accounts;
	private final RoleChangeGuardRepository guards;


	@Transactional(readOnly = true)
	public List<UserView> listUsers() {
		return accounts.findAllByOrderByIdAsc()
		               .stream().map(UserView::from).toList();
	}


	@Transactional(isolation = Isolation.READ_COMMITTED)
	public UserView grant(long targetId, Jwt caller) {
		Account target = lockedTarget(targetId, caller);
		target.grantManager();
		return UserView.from(target);
	}

	@Transactional(isolation = Isolation.READ_COMMITTED)
	public UserView revoke(long targetId, Jwt caller) {
		Account target = lockedTarget(targetId, caller);

		if (target.isManager() && accounts.countWithRole(Role.MANAGER) <= 1) {
			throw new ResponseStatusException(HttpStatus.CONFLICT);
		}

		target.revokeManager();
		return UserView.from(target);
	}

	private Account lockedTarget(long targetId, Jwt caller) {
		// the next line is just to prevent other managers from making write when a transaction is processing
		guards.findLockedById(1)
		      .orElseThrow(() -> new IllegalStateException("Missing role guard"));

		long callerId = Long.parseLong(caller.getSubject());

		// make sure that the caller is a manager
		accounts.findById(callerId)
		        .filter(Account::isManager)
		        .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN));

		return accounts.findById(targetId)
		               .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
	}
}
