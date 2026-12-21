package com.example.springsecurity.tasks;

import com.example.springsecurity.tasks.dtos.TaskView;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

import java.util.List;


@RestController
public class TaskController {

	private final TaskService tasks;

	public TaskController(TaskService tasks) {
		this.tasks = tasks;
	}

	@GetMapping("/hello")
	public String hello() {
		return "Task Manager is running";
	}

	@GetMapping("/me")
	public String me(Authentication caller) {
		return caller.getName();
	}

	public record CreateTask(@NotBlank @Size(max = 120) String title) {}
	public record AssignTask(@NotBlank @Size(max = 50) String username) {}

	@PostMapping("/tasks")
	@ResponseStatus(HttpStatus.CREATED)
	public TaskView create(@Valid @RequestBody CreateTask request) {
		return tasks.create(request.title());
	}

	@GetMapping("/tasks/unassigned")
	public List<TaskView> unassigned() {
		return tasks.unassigned();
	}

	@PostMapping("/tasks/{id}/assign")
	public TaskView assign(@PathVariable("id") long id,
	                       @Valid @RequestBody AssignTask request) {
		return tasks.assign(id, request.username());
	}

	@GetMapping("/tasks/mine")
	public List<TaskView> mine(@AuthenticationPrincipal Jwt caller) {
		return tasks.mine(caller);
	}

	@GetMapping("/tasks/{id}")
	public TaskView one(@PathVariable("id") long id,
	                    @AuthenticationPrincipal Jwt caller) {
		return tasks.one(id, caller);
	}

	@PostMapping("/tasks/{id}/complete")
	public TaskView complete(@PathVariable("id") long id,
	                         @AuthenticationPrincipal Jwt caller) {
		return tasks.complete(id, caller);
	}
}
