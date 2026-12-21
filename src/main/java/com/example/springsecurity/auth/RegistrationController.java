package com.example.springsecurity.auth;

import com.example.springsecurity.auth.dtos.RegisterRequest;
import com.example.springsecurity.auth.dtos.RegisteredMember;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class RegistrationController {
	private final RegistrationService registrationService;

	@PostMapping("/register")
	@ResponseStatus(HttpStatus.CREATED)
	public RegisteredMember register(@Valid @RequestBody RegisterRequest request) {
		return registrationService.register(request);
	}
}
