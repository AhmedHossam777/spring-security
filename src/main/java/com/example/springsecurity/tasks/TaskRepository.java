package com.example.springsecurity.tasks;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;

import java.util.List;
import java.util.Optional;

public interface TaskRepository extends JpaRepository<Task, Long> {
	List<Task> findAllByAssigneeIdIsNullOrderByIdAsc();

	List<Task> findAllByAssigneeIdOrderByIdAsc(Long assigneeId);

	Optional<Task> findByIdAndAssigneeId(Long id, Long assigneeId);

	@Lock(LockModeType.PESSIMISTIC_WRITE)
	Optional<Task> findLockedById(Long id);
}