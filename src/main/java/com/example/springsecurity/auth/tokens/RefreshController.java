package com.example.springsecurity.auth.tokens;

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
public class RefreshController {

	private final TokenService tokens;

	public RefreshController(TokenService tokens) {
		this.tokens = tokens;
	}

	@PostMapping("/refresh")
	public ResponseEntity<TokenPair> refresh(@Valid @RequestBody RefreshRequest request) {
		TokenPair pair = tokens.rotate(request.refreshToken())
		                       .orElseThrow(() -> new BadCredentialsException("Invalid refresh token"));

		return ResponseEntity.ok()
		                     .cacheControl(CacheControl.noStore())
		                     .body(pair);
	}

	@ExceptionHandler(BadCredentialsException.class)
	@ResponseStatus(HttpStatus.UNAUTHORIZED)
	public Map<String, String> invalidToken() {
		return Map.of("error", "invalid_refresh_token");
	}

	@ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
	@ResponseStatus(HttpStatus.BAD_REQUEST)
	public Map<String, String> invalidRequest() {
		return Map.of("error", "invalid_refresh_request");
	}
}
