package com.example.springsecurity.auth;

import com.example.springsecurity.auth.dtos.AccessToken;
import com.example.springsecurity.auth.dtos.LoginRequest;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/auth")
public class LoginController {

	private final LoginService logins;

	public LoginController(LoginService logins) {
		this.logins = logins;
	}

	@PostMapping("/login")
	public ResponseEntity<AccessToken> login(@Valid @RequestBody LoginRequest request) {
		return ResponseEntity.ok()
		                     .cacheControl(CacheControl.noStore())
		                     .body(logins.login(request));
	}

	@ExceptionHandler(BadCredentialsException.class)
	@ResponseStatus(HttpStatus.UNAUTHORIZED)
	public Map<String, String> wrongCredentials() {
		return Map.of("error", "invalid_credentials");
	}

	@ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
	@ResponseStatus(HttpStatus.BAD_REQUEST)
	public Map<String, String> invalidRequest() {
		return Map.of("error", "invalid_login_request");
	}
}