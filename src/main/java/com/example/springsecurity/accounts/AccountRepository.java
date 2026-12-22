package com.example.springsecurity.accounts;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface AccountRepository extends JpaRepository<Account, Long> {
	Optional<Account> findByUsername(String username);

	@EntityGraph(attributePaths = "roles")
	List<Account> findAllByOrderByIdAsc();

	// Role changes must leave at least one manager.
	@Query("select count(a) from Account a join a.roles r where r = :role")
	long countWithRole(@Param("role") Role role);
}
