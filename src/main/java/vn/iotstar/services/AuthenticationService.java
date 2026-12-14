package vn.iotstar.services;

import java.util.Locale;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import vn.iotstar.entity.User;
import vn.iotstar.exception.DuplicateEmailException;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
public class AuthenticationService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final AuthenticationManager authenticationManager;

	public AuthenticationService(
			UserRepository userRepository,
			PasswordEncoder passwordEncoder,
			AuthenticationManager authenticationManager) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
		this.authenticationManager = authenticationManager;
	}

	@Transactional
	public User signup(RegisterUserModel input) {
		String email = input.email().trim().toLowerCase(Locale.ROOT);
		if (userRepository.existsByEmail(email)) {
			throw new DuplicateEmailException();
		}

		User user = new User();
		user.setFullName(input.fullName().trim());
		user.setEmail(email);
		user.setPassword(passwordEncoder.encode(input.password()));
		user.setImages("/images/default-avatar.svg");
		return userRepository.save(user);
	}

	public User authenticate(LoginUserModel input) {
		Authentication authentication = authenticationManager.authenticate(
				new UsernamePasswordAuthenticationToken(input.email().trim().toLowerCase(Locale.ROOT), input.password()));
		return (User) authentication.getPrincipal();
	}
}
