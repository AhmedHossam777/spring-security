package com.example.springsecurity.auth.registration;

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
