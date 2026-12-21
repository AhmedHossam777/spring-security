package com.example.springsecurity.auth;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface AccountRepository extends JpaRepository<Account, Long> {
	Optional<Account> findByUsername(String username);

	@EntityGraph(attributePaths = "roles") // this populates the roles field inside Account, as role is a collection
	List<Account> findAllByOrderByIdAsc();

	// we need to make sure that the system has at least one manager, we will use this method for that
	@Query("select count(a) from Account a join a.roles r where r = :role")
	long countWithRole(@Param("role") Role role);
}