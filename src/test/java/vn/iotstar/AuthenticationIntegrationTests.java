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
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.servlet.http.Cookie;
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
import org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.User;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.RevokedAccessTokenRepository;
import vn.iotstar.repository.UserRepository;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = JwtDemoApplication.class)
@AutoConfigureMockMvc(print = MockMvcPrint.NONE)
@ActiveProfiles("test")
class AuthenticationIntegrationTests {

	private static final String TEST_SECRET = createTestSecret();
	private static final String EMAIL = "student@example.test";
	private static final String PASSWORD = "correct horse battery";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private RefreshTokenRepository refreshTokenRepository;

	@Autowired
	private RevokedAccessTokenRepository revokedAccessTokenRepository;

	@DynamicPropertySource
	static void configureProperties(DynamicPropertyRegistry registry) {
		registry.add("security.jwt.secret-key", () -> TEST_SECRET);
		registry.add("security.jwt.expiration-time", () -> "3600000");
		registry.add("security.jwt.issuer", () -> "jwt-demo");
		registry.add("security.refresh-token.expiration-time", () -> "604800000");
		registry.add("security.refresh-token.cookie-secure", () -> "false");
	}

	@BeforeEach
	void clearUsers() {
		refreshTokenRepository.deleteAllInBatch();
		revokedAccessTokenRepository.deleteAllInBatch();
		userRepository.deleteAllInBatch();
	}

	@Test
	void signupAndLoginSucceedWithoutReturningPasswordHash() throws Exception {
		mockMvc.perform(post("/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content(signupBody()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.images").value("/images/default-avatar.svg"))
				.andExpect(jsonPath("$.password").doesNotExist());

		LoginTokens tokens = loginAndReadTokens();
		assertThat(tokens.accessToken()).isNotBlank();
		assertThat(tokens.refreshToken()).hasSize(43);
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

	@Test
	void refreshRotatesCookieAndRevokesThePreviousAccessToken() throws Exception {
		signup();
		LoginTokens previous = loginAndReadTokens();
		String expiredAccessToken = expiredToken();

		MvcResult result = mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", previous.refreshToken()))
						.header("Authorization", "Bearer " + expiredAccessToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.refreshToken").doesNotExist())
				.andExpect(jsonPath("$.token", not(emptyOrNullString())))
				.andReturn();
		LoginTokens replacement = new LoginTokens(
				readAccessToken(result),
				result.getResponse().getCookie("refresh_token").getValue());

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + previous.accessToken()))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + replacement.accessToken()))
				.andExpect(status().isOk());

		var storedHashes = refreshTokenRepository.findAll().stream()
				.map(RefreshToken::getTokenHash)
				.toList();
		assertThat(storedHashes).contains(hash(previous.refreshToken()), hash(replacement.refreshToken()));
		assertThat(storedHashes).doesNotContain(previous.refreshToken(), replacement.refreshToken());
	}

	@Test
	void reusingRevokedRefreshTokenRevokesItsEntireFamilyAndCommits() throws Exception {
		signup();
		LoginTokens initial = loginAndReadTokens();
		LoginTokens replacement = refresh(initial.refreshToken());

		mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", initial.refreshToken())))
				.andExpect(status().isUnauthorized());

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + replacement.accessToken()))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", replacement.refreshToken())))
				.andExpect(status().isUnauthorized());
		assertThat(refreshTokenRepository.findAll())
				.allSatisfy(token -> assertThat(token.getRevokedAt()).isNotNull());
	}

	@Test
	void logoutRevokesCurrentSessionAndExpiresCookie() throws Exception {
		signup();
		LoginTokens tokens = loginAndReadTokens();

		MvcResult result = mockMvc.perform(post("/auth/logout")
						.cookie(new Cookie("refresh_token", tokens.refreshToken())))
				.andExpect(status().isNoContent())
				.andReturn();

		assertThat(result.getResponse().getHeader("Set-Cookie"))
				.contains("Path=/auth", "HttpOnly", "SameSite=Strict", "Max-Age=0");
		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + tokens.accessToken()))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", tokens.refreshToken())))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void logoutAllRequiresAuthenticationAndRevokesEverySession() throws Exception {
		signup();
		LoginTokens first = loginAndReadTokens();
		LoginTokens second = loginAndReadTokens();

		mockMvc.perform(post("/auth/logout-all"))
				.andExpect(status().isForbidden());
		mockMvc.perform(post("/auth/logout-all")
						.header("Authorization", "Bearer " + first.accessToken()))
				.andExpect(status().isNoContent());

		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + first.accessToken()))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + second.accessToken()))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", first.refreshToken())))
				.andExpect(status().isUnauthorized());
		mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", second.refreshToken())))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void concurrentRefreshRequestsAllowOnlyOneSuccess() throws Exception {
		signup();
		LoginTokens initial = loginAndReadTokens();
		CountDownLatch ready = new CountDownLatch(2);
		CountDownLatch start = new CountDownLatch(1);
		ExecutorService executor = Executors.newFixedThreadPool(2);

		try {
			Future<Integer> first = executor.submit(() -> refreshStatus(initial.refreshToken(), ready, start));
			Future<Integer> second = executor.submit(() -> refreshStatus(initial.refreshToken(), ready, start));
			assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
			start.countDown();
			assertThat(java.util.List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS)))
					.containsExactlyInAnyOrder(200, 401);
		} finally {
			executor.shutdownNow();
		}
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
				.andExpect(jsonPath("$.refreshToken").doesNotExist())
				.andReturn();
		return readAccessToken(result);
	}

	private LoginTokens loginAndReadTokens() throws Exception {
		MvcResult result = mockMvc.perform(post("/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.content(loginBody(PASSWORD)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.expiresIn").value(3600000))
				.andExpect(jsonPath("$.token", not(emptyOrNullString())))
				.andExpect(jsonPath("$.refreshToken").doesNotExist())
				.andReturn();
		Cookie refreshCookie = result.getResponse().getCookie("refresh_token");
		assertThat(refreshCookie).isNotNull();
		assertThat(result.getResponse().getHeader("Set-Cookie"))
				.contains("Path=/auth", "HttpOnly", "SameSite=Strict")
				.doesNotContain("Secure");
		return new LoginTokens(readAccessToken(result), refreshCookie.getValue());
	}

	private String readAccessToken(MvcResult result) throws Exception {
		Matcher tokenMatcher = Pattern.compile("\"token\"\\s*:\\s*\"([^\"]+)\"")
				.matcher(result.getResponse().getContentAsString());
		if (!tokenMatcher.find()) {
			throw new AssertionError("Login response did not contain an access token");
		}
		return tokenMatcher.group(1);
	}

	private LoginTokens refresh(String refreshToken) throws Exception {
		MvcResult result = mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", refreshToken)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.refreshToken").doesNotExist())
				.andReturn();
		Cookie replacementCookie = result.getResponse().getCookie("refresh_token");
		assertThat(replacementCookie).isNotNull();
		return new LoginTokens(readAccessToken(result), replacementCookie.getValue());
	}

	private int refreshStatus(String refreshToken, CountDownLatch ready, CountDownLatch start) throws Exception {
		ready.countDown();
		if (!start.await(5, TimeUnit.SECONDS)) {
			throw new AssertionError("Concurrent refresh start timed out");
		}
		return mockMvc.perform(post("/auth/refresh")
						.cookie(new Cookie("refresh_token", refreshToken)))
				.andReturn()
				.getResponse()
				.getStatus();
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

	private String hash(String token) throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(token.getBytes(StandardCharsets.UTF_8));
		return HexFormat.of().formatHex(digest);
	}

	private record LoginTokens(String accessToken, String refreshToken) {
	}
}
