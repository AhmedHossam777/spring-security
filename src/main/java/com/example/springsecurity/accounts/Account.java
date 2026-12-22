package com.example.springsecurity.accounts;

import jakarta.persistence.*;
import lombok.Getter;

import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "accounts")
public class Account {
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	@Getter
	private long id;

	@Getter
	@Column(nullable = false, unique = true, length = 50)
	private String username;

	@Getter
	@Column(name = "password_hash", nullable = false)
	private String passwordHash;

	@ElementCollection
	@CollectionTable(name = "account_roles",
					joinColumns = @JoinColumn(name = "account_id"))
	@Enumerated(EnumType.STRING)
	@Column(name = "role_name", nullable = false, length = 20)
	private Set<Role> roles = new HashSet<>();

	protected Account() {}

	public Account(String username, String passwordHash, Role role) {
		this.username = username;
		this.passwordHash = passwordHash;
		this.roles.add(role);
	}

	public Set<Role> getRoles() {
		return Set.copyOf(roles);
	}

	public boolean isManager() {
		return roles.contains(Role.MANAGER);
	}

	public void grantManager() {
		roles.add(Role.MANAGER);
	}

	public void revokeManager() {
		if (roles.remove(Role.MANAGER) && roles.isEmpty()) {
			roles.add(Role.MEMBER);
		}
	}
}
