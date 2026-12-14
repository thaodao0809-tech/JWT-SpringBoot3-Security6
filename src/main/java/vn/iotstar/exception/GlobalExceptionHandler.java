package vn.iotstar.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class GlobalExceptionHandler {

	@ExceptionHandler(DuplicateEmailException.class)
	public ResponseEntity<ProblemDetail> handleDuplicateEmail(DuplicateEmailException exception) {
		return problem(HttpStatus.CONFLICT, exception.getMessage());
	}

	@ExceptionHandler(BadCredentialsException.class)
	public ResponseEntity<ProblemDetail> handleBadCredentials() {
		return problem(HttpStatus.UNAUTHORIZED, "Email or password is incorrect");
	}

	@ExceptionHandler(InvalidTokenException.class)
	public ResponseEntity<ProblemDetail> handleInvalidToken() {
		return problem(HttpStatus.UNAUTHORIZED, "Invalid or expired bearer token");
	}

	@ExceptionHandler(AccountStatusException.class)
	public ResponseEntity<ProblemDetail> handleAccountStatus() {
		return problem(HttpStatus.FORBIDDEN, "The account is locked or disabled");
	}

	@ExceptionHandler(AccessDeniedException.class)
	public ResponseEntity<ProblemDetail> handleAccessDenied() {
		return problem(HttpStatus.FORBIDDEN, "You are not authorized to access this resource");
	}

	private ResponseEntity<ProblemDetail> problem(HttpStatus status, String detail) {
		return ResponseEntity.status(status).body(ProblemDetail.forStatusAndDetail(status, detail));
	}
}
