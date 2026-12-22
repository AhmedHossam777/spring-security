package com.example.springsecurity.auth.registration;

import org.hibernate.exception.ConstraintViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(assignableTypes = RegistrationController.class)
public class RegistrationErrors {
	public record Failure(String error) {}

	@ExceptionHandler({
					MethodArgumentNotValidException.class,
					HttpMessageNotReadableException.class
	})
	public ResponseEntity<Failure> invalidRequest() {
		return ResponseEntity.badRequest().body(new Failure("invalid_registration"));
	}

	@ExceptionHandler(ConstraintViolationException.class)
	public ResponseEntity<Failure> constraintFailure(ConstraintViolationException ex) {
		if ("accounts_username_key".equals(ex.getConstraintName())) {
			return ResponseEntity.status(HttpStatus.CONFLICT)
			                     .body(new Failure("username_taken"));
		}
		return ResponseEntity.internalServerError()
		                     .body(new Failure("registration_failed"));
	}
}
