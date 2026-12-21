package com.example.springsecurity.auth;

import com.example.springsecurity.auth.dtos.UserView;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/users")
@RequiredArgsConstructor
public class RoleController {

	private final RoleService roles;

	@GetMapping
	public List<UserView> listUsers() {
		return roles.listUsers();
	}

	@PutMapping("/{id}/roles/manager")
	public UserView grant(@PathVariable("id") long targetId,
	                      @AuthenticationPrincipal Jwt caller) {
		return roles.grant(targetId, caller);
	}

	@DeleteMapping("/{id}/roles/manager")
	public UserView revoke(@PathVariable("id") long targetId,
	                       @AuthenticationPrincipal Jwt caller) {
		return roles.revoke(targetId, caller);
	}
}