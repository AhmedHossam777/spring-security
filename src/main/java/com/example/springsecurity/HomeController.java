package com.example.springsecurity;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HomeController {

	@GetMapping("/hello")
	public String hello() {
		return "Task Manager is running";
	}

	@GetMapping("/me")
	public String me(Authentication caller) {
		return caller.getName();
	}
}
