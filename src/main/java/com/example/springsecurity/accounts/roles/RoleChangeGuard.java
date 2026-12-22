package com.example.springsecurity.accounts.roles;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "role_change_guard")
public class RoleChangeGuard {
	@Id
	private Integer id;

	protected RoleChangeGuard() {}
}
