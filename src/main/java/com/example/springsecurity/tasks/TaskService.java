package com.example.springsecurity.tasks;

import com.example.springsecurity.auth.Account;
import com.example.springsecurity.auth.AccountRepository;
import com.example.springsecurity.auth.Role;
import com.example.springsecurity.tasks.dtos.TaskView;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
public class TaskService {

	private final TaskRepository tasks;
	private final AccountRepository accounts;

	public TaskService(TaskRepository tasks, AccountRepository accounts) {
		this.tasks = tasks;
		this.accounts = accounts;
	}

	@PreAuthorize("hasRole('MANAGER')")
	@Transactional
	public TaskView create(String title) {
		Task saved = tasks.save(new Task(title.strip()));
		return TaskView.from(saved);
	}

	@PreAuthorize("hasRole('MANAGER')")
	@Transactional(readOnly = true)
	public List<TaskView> unassigned() {
		return tasks.findAllByAssigneeIdIsNullOrderByIdAsc()
		            .stream().map(TaskView::from).toList();
	}

	@PreAuthorize("hasRole('MANAGER')")
	@Transactional
	public TaskView assign(long taskId, String username) {
		Task task = tasks.findLockedById(taskId)
		                 .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

		if (task.getAssigneeId() != null) {
			throw new ResponseStatusException(HttpStatus.CONFLICT);
		}

		Account member = accounts.findByUsername(username)
		                         .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

		if (!member.getRoles().contains(Role.MEMBER)) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
		}

		task.assignTo(member.getId());
		return TaskView.from(task);
	}

	@PreAuthorize("hasRole('MEMBER')")
	@Transactional(readOnly = true)
	public List<TaskView> mine(Jwt caller) {
		long memberId = Long.parseLong(caller.getSubject());
		return tasks.findAllByAssigneeIdOrderByIdAsc(memberId)
		            .stream().map(TaskView::from).toList();
	}

	@PreAuthorize("hasRole('MEMBER')")
	@Transactional(readOnly = true)
	public TaskView one(long taskId, Jwt caller) {
		return TaskView.from(ownedTask(taskId, caller));
	}

	@PreAuthorize("hasRole('MEMBER')")
	@Transactional
	public TaskView complete(long taskId, Jwt caller) {
		Task task = ownedTask(taskId, caller);
		task.complete();
		return TaskView.from(task);
	}

	private Task ownedTask(long taskId, Jwt caller) {
		long memberId = Long.parseLong(caller.getSubject());
		return tasks.findByIdAndAssigneeId(taskId, memberId)
		            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
	}
}