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

import javax.crypto.SecretKey;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

	private final ObjectMapper objectMapper = new ObjectMapper();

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
		JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
		return body.get("token").asText();
	}

	private String expiredToken() {
		SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_SECRET));
		Instant expiredAt = Instant.now().minusSeconds(1);
		return Jwts.builder()
				.issuer("jwt-demo")
				.subject(EMAIL)
				.issuedAt(Date.from(expiredAt.minusSeconds(60)))
				.expiration(Date.from(expiredAt))
				.signWith(key, Jwts.SIG.HS256)
				.compact();
	}

	private String signupBody() throws Exception {
		return objectMapper.writeValueAsString(new SignupRequest(EMAIL, PASSWORD, "JWT Student"));
	}

	private String loginBody(String password) throws Exception {
		return objectMapper.writeValueAsString(new LoginRequest(EMAIL, password));
	}

	private static String createTestSecret() {
		byte[] key = new byte[32];
		new java.security.SecureRandom().nextBytes(key);
		return Base64.getEncoder().encodeToString(key);
	}

	private record SignupRequest(String email, String password, String fullName) {
	}

	private record LoginRequest(String email, String password) {
	}
}
