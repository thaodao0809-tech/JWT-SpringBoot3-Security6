package vn.iotstar.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.JwtService;

@RestController
@RequestMapping("/auth")
public class AuthenticationController {

	private final AuthenticationService authenticationService;
	private final JwtService jwtService;

	public AuthenticationController(AuthenticationService authenticationService, JwtService jwtService) {
		this.authenticationService = authenticationService;
		this.jwtService = jwtService;
	}

	@PostMapping("/signup")
	public ResponseEntity<User> signup(@RequestBody RegisterUserModel input) {
		return ResponseEntity.ok(authenticationService.signup(input));
	}

	@PostMapping("/login")
	public ResponseEntity<LoginResponse> login(@RequestBody LoginUserModel input) {
		User user = authenticationService.authenticate(input);
		return ResponseEntity.ok(new LoginResponse(jwtService.generateToken(user), jwtService.getExpirationTime()));
	}
}
