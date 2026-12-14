package vn.iotstar.services;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.RevokedAccessToken;
import vn.iotstar.entity.User;
import vn.iotstar.exception.InvalidTokenException;
import vn.iotstar.exception.RefreshTokenReuseException;
import vn.iotstar.repository.RefreshTokenRepository;
import vn.iotstar.repository.RevokedAccessTokenRepository;

@Service
public class TokenManagementService {

	private final RefreshTokenRepository refreshTokenRepository;
	private final RevokedAccessTokenRepository revokedAccessTokenRepository;
	private final JwtService jwtService;
	private final long refreshTokenExpiration;
	private final SecureRandom secureRandom = new SecureRandom();

	public TokenManagementService(
			RefreshTokenRepository refreshTokenRepository,
			RevokedAccessTokenRepository revokedAccessTokenRepository,
			JwtService jwtService,
			@Value("${security.refresh-token.expiration-time:604800000}") long refreshTokenExpiration) {
		this.refreshTokenRepository = refreshTokenRepository;
		this.revokedAccessTokenRepository = revokedAccessTokenRepository;
		this.jwtService = jwtService;
		this.refreshTokenExpiration = refreshTokenExpiration;
	}

	@Transactional
	public IssuedTokens createLoginTokens(User user) {
		return createTokenPair(user, UUID.randomUUID().toString()).issuedTokens();
	}

	@Transactional(noRollbackFor = RefreshTokenReuseException.class)
	public IssuedTokens refresh(String rawRefreshToken) {
		if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
			throw new InvalidTokenException("Refresh token is missing");
		}

		RefreshToken current = refreshTokenRepository.findByTokenHashForUpdate(hash(rawRefreshToken))
				.orElseThrow(() -> new InvalidTokenException("Refresh token is invalid"));
		Instant now = Instant.now();
		if (current.getRevokedAt() != null) {
			revokeFamily(current.getFamilyId(), now);
			throw new RefreshTokenReuseException();
		}
		if (!current.getExpiresAt().isAfter(now)) {
			throw new InvalidTokenException("Refresh token is expired");
		}

		revoke(current, now);
		TokenPair replacement = createTokenPair(current.getUser(), current.getFamilyId());
		current.setReplacedById(replacement.refreshTokenRecord().getId());
		return replacement.issuedTokens();
	}

	@Transactional
	public void logout(String rawRefreshToken) {
		if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
			return;
		}
		refreshTokenRepository.findByTokenHashForUpdate(hash(rawRefreshToken))
				.filter(token -> token.getRevokedAt() == null)
				.ifPresent(token -> revoke(token, Instant.now()));
	}

	@Transactional
	public void logoutAll(User user) {
		Instant now = Instant.now();
		List<RefreshToken> activeTokens = refreshTokenRepository.findActiveByUserIdForUpdate(user.getId());
		activeTokens.forEach(token -> revoke(token, now));
	}

	@Transactional
	public void cleanupExpiredTokens() {
		Instant now = Instant.now();
		refreshTokenRepository.deleteByExpiresAtBefore(now);
		revokedAccessTokenRepository.deleteByExpiresAtBefore(now);
	}

	private TokenPair createTokenPair(User user, String familyId) {
		Instant now = Instant.now();
		String accessToken = jwtService.generateToken(user);
		JwtService.TokenClaims accessClaims = jwtService.validate(accessToken);

		String rawRefreshToken = newRefreshToken();
		RefreshToken refreshToken = new RefreshToken();
		refreshToken.setTokenHash(hash(rawRefreshToken));
		refreshToken.setUser(user);
		refreshToken.setFamilyId(familyId);
		refreshToken.setAccessJti(accessClaims.tokenId());
		refreshToken.setAccessExpiresAt(accessClaims.expiresAt());
		refreshToken.setExpiresAt(now.plusMillis(refreshTokenExpiration));
		RefreshToken savedRefreshToken = refreshTokenRepository.save(refreshToken);

		return new TokenPair(
				new IssuedTokens(accessToken, jwtService.getExpirationTime(), rawRefreshToken),
				savedRefreshToken);
	}

	private void revokeFamily(String familyId, Instant now) {
		for (RefreshToken token : refreshTokenRepository.findFamilyForUpdate(familyId)) {
			if (token.getRevokedAt() == null) {
				revoke(token, now);
			}
		}
	}

	private void revoke(RefreshToken token, Instant now) {
		token.setRevokedAt(now);
		if (!revokedAccessTokenRepository.existsById(token.getAccessJti())) {
			revokedAccessTokenRepository.save(
					new RevokedAccessToken(token.getAccessJti(), token.getAccessExpiresAt()));
		}
	}

	private String newRefreshToken() {
		byte[] randomBytes = new byte[32];
		secureRandom.nextBytes(randomBytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
	}

	private String hash(String rawRefreshToken) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(rawRefreshToken.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(digest);
		} catch (NoSuchAlgorithmException exception) {
			throw new IllegalStateException("SHA-256 is unavailable", exception);
		}
	}

	private record TokenPair(IssuedTokens issuedTokens, RefreshToken refreshTokenRecord) {
	}

	public record IssuedTokens(String accessToken, long expiresIn, String refreshToken) {
	}
}
