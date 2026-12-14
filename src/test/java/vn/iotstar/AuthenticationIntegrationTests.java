package vn.iotstar;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import vn.iotstar.entity.User;
import vn.iotstar.repository.UserRepository;

@SpringBootTest(classes = JwtDemoApplication.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthenticationIntegrationTests {

	private static final String TEST_SECRET = createTestSecret();
	private static final String EMAIL = "student@example.test";
	private static final String PASSWORD = "correct horse battery";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@DynamicPropertySource
	static void configureProperties(DynamicPropertyRegistry registry) {
		registry.add("security.jwt.secret-key", () -> TEST_SECRET);
		registry.add("security.jwt.expiration-time", () -> "3600000");
		registry.add("security.jwt.issuer", () -> "jwt-demo");
	}

	@BeforeEach
	void clearUsers() {
		userRepository.deleteAll();
	}

	@Test
	void signupAndLoginSucceedWithoutReturningPasswordHash() throws Exception {
		mockMvc.perform(post("/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content(signupBody()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.images").value("/images/default-avatar.svg"))
				.andExpect(jsonPath("$.password").doesNotExist());

		String token = loginAndReadToken(PASSWORD);
		org.assertj.core.api.Assertions.assertThat(token).isNotBlank();
	}

	@Test
	void duplicateEmailReturnsConflictAndWrongPasswordReturnsUnauthorized() throws Exception {
		signup();

		mockMvc.perform(post("/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content(signupBody()))
				.andExpect(status().isConflict());

		mockMvc.perform(post("/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.content(loginBody("wrong password")))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void usersMeRequiresValidBearerToken() throws Exception {
		signup();
		String token = loginAndReadToken(PASSWORD);

		mockMvc.perform(get("/users/me"))
				.andExpect(status().isForbidden());

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.email").value(EMAIL))
				.andExpect(jsonPath("$.password").doesNotExist());

		mockMvc.perform(get("/users").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk());
		mockMvc.perform(get("/users/").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk());
	}

	@Test
	void malformedTamperedAndExpiredTokensReturnUnauthorized() throws Exception {
		signup();
		String validToken = loginAndReadToken(PASSWORD);
		String[] parts = validToken.split("\\.");
		String replacement = parts[2].startsWith("A") ? "B" : "A";
		String tampered = parts[0] + "." + parts[1] + "." + replacement + parts[2].substring(1);

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer not-a-jwt"))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + tampered))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + expiredToken()))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void tokenWithWrongAlgorithmReturnsUnauthorized() throws Exception {
		signup();
		String token = tokenWithAlgorithm(JWSAlgorithm.HS384, Date.from(Instant.now().plusSeconds(60)));

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + token))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void lockedAccountReturnsForbidden() throws Exception {
		signup();
		User user = userRepository.findByEmail(EMAIL).orElseThrow();
		user.setAccountNonLocked(false);
		userRepository.save(user);

		mockMvc.perform(post("/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.content(loginBody(PASSWORD)))
				.andExpect(status().isForbidden());
	}

	@Test
	void loginAndProfilePagesRender() throws Exception {
		mockMvc.perform(get("/login"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"signupForm\"")))
				.andExpect(content().string(containsString("Đăng ký")))
				.andExpect(content().string(containsString("/css/app.css")));
		mockMvc.perform(get("/user/profile"))
				.andExpect(status().isOk());
		mockMvc.perform(get("/css/app.css"))
				.andExpect(status().isOk());
	}

	private void signup() throws Exception {
		mockMvc.perform(post("/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content(signupBody()))
				.andExpect(status().isOk());
	}

	private String loginAndReadToken(String password) throws Exception {
		MvcResult result = mockMvc.perform(post("/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.content(loginBody(password)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.expiresIn").value(3600000))
				.andExpect(jsonPath("$.token", not(emptyOrNullString())))
				.andReturn();
		Matcher tokenMatcher = Pattern.compile("\"token\"\\s*:\\s*\"([^\"]+)\"")
				.matcher(result.getResponse().getContentAsString());
		if (!tokenMatcher.find()) {
			throw new AssertionError("Login response did not contain an access token");
		}
		return tokenMatcher.group(1);
	}

	private String expiredToken() throws JOSEException {
		Instant expiredAt = Instant.now().minusSeconds(1);
		return tokenWithAlgorithm(JWSAlgorithm.HS256, Date.from(expiredAt));
	}

	private String tokenWithAlgorithm(JWSAlgorithm algorithm, Date expiration) throws JOSEException {
		Instant issuedAt = Instant.now().minusSeconds(60);
		SignedJWT jwt = new SignedJWT(
				new JWSHeader.Builder(algorithm).type(JOSEObjectType.JWT).build(),
				new JWTClaimsSet.Builder()
						.issuer("jwt-demo")
						.subject(EMAIL)
						.issueTime(Date.from(issuedAt))
						.expirationTime(expiration)
						.jwtID(UUID.randomUUID().toString())
						.build());
		byte[] signingKey = algorithm.equals(JWSAlgorithm.HS256)
				? Base64.getDecoder().decode(TEST_SECRET)
				: createTestKey(48);
		jwt.sign(new MACSigner(signingKey));
		return jwt.serialize();
	}

	private String signupBody() throws Exception {
		return "{\"email\":\"" + EMAIL + "\",\"password\":\"" + PASSWORD
				+ "\",\"fullName\":\"JWT Student\"}";
	}

	private String loginBody(String password) throws Exception {
		return "{\"email\":\"" + EMAIL + "\",\"password\":\"" + password + "\"}";
	}

	private static String createTestSecret() {
		return Base64.getEncoder().encodeToString(createTestKey(32));
	}

	private static byte[] createTestKey(int length) {
		byte[] key = new byte[length];
		new java.security.SecureRandom().nextBytes(key);
		return key;
	}
}
