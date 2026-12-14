package vn.iotstar.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenManagementService;
import vn.iotstar.services.TokenManagementService.IssuedTokens;

@RestController
@RequestMapping("/auth")
public class AuthenticationController {

	private static final String REFRESH_COOKIE = "refresh_token";
	private static final long REFRESH_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

	private final AuthenticationService authenticationService;
	private final TokenManagementService tokenManagementService;
	private final boolean refreshCookieSecure;

	public AuthenticationController(
			AuthenticationService authenticationService,
			TokenManagementService tokenManagementService,
			@Value("${security.refresh-token.cookie-secure:false}") boolean refreshCookieSecure) {
		this.authenticationService = authenticationService;
		this.tokenManagementService = tokenManagementService;
		this.refreshCookieSecure = refreshCookieSecure;
	}

	@PostMapping("/signup")
	public ResponseEntity<User> signup(@RequestBody RegisterUserModel input) {
		return ResponseEntity.ok(authenticationService.signup(input));
	}

	@PostMapping("/login")
	public ResponseEntity<LoginResponse> login(@RequestBody LoginUserModel input) {
		User user = authenticationService.authenticate(input);
		return tokenResponse(tokenManagementService.createLoginTokens(user));
	}

	@PostMapping("/refresh")
	public ResponseEntity<LoginResponse> refresh(
			@CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
		return tokenResponse(tokenManagementService.refresh(refreshToken));
	}

	@PostMapping("/logout")
	public ResponseEntity<Void> logout(
			@CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
		tokenManagementService.logout(refreshToken);
		return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, clearRefreshCookie().toString()).build();
	}

	@PostMapping("/logout-all")
	public ResponseEntity<Void> logoutAll(@org.springframework.security.core.annotation.AuthenticationPrincipal User user) {
		tokenManagementService.logoutAll(user);
		return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, clearRefreshCookie().toString()).build();
	}

	private ResponseEntity<LoginResponse> tokenResponse(IssuedTokens tokens) {
		ResponseCookie cookie = ResponseCookie.from(REFRESH_COOKIE, tokens.refreshToken())
				.httpOnly(true)
				.secure(refreshCookieSecure)
				.sameSite("Strict")
				.path("/auth")
				.maxAge(REFRESH_COOKIE_MAX_AGE_SECONDS)
				.build();
		LoginResponse response = new LoginResponse(tokens.accessToken(), tokens.expiresIn());
		return ResponseEntity.ok()
				.header(HttpHeaders.SET_COOKIE, cookie.toString())
				.body(response);
	}

	private ResponseCookie clearRefreshCookie() {
		return ResponseCookie.from(REFRESH_COOKIE, "")
				.httpOnly(true)
				.secure(refreshCookieSecure)
				.sameSite("Strict")
				.path("/auth")
				.maxAge(0)
				.build();
	}
}
