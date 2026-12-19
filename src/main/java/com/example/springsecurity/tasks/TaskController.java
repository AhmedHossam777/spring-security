package com.example.springsecurity.tasks;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
public class TaskController {

	@GetMapping("/hello")
	public String hello() {
		return "Task Manager is running";
	}

	@GetMapping("/me")
	public String me(Authentication caller){
		return caller.getName();
	}

	record Task(long id, String title) {}

	@GetMapping("/tasks/unassigned")
	public List<Task> unassigned() {
		System.out.println("Inside unassigned()");
		return List.of(new Task(41, "Fix the checkout button"));
	}
}
