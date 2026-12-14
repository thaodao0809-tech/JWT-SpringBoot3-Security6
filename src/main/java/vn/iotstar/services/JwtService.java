package vn.iotstar.services;

import java.text.ParseException;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import vn.iotstar.exception.InvalidTokenException;

@Service
public class JwtService {

	private final byte[] signingKey;
	private final long jwtExpiration;
	private final String issuer;

	public JwtService(
			@Value("${security.jwt.secret-key}") String secretKey,
			@Value("${security.jwt.expiration-time}") long jwtExpiration,
			@Value("${security.jwt.issuer}") String issuer) {
		this.signingKey = Base64.getDecoder().decode(secretKey);
		if (signingKey.length < 32) {
			throw new IllegalArgumentException("JWT secret must decode to at least 32 bytes");
		}
		this.jwtExpiration = jwtExpiration;
		this.issuer = issuer;
	}

	public String generateToken(UserDetails userDetails) {
		Instant issuedAt = Instant.now();
		JWTClaimsSet claims = new JWTClaimsSet.Builder()
				.subject(userDetails.getUsername())
				.issuer(issuer)
				.issueTime(Date.from(issuedAt))
				.expirationTime(Date.from(issuedAt.plusMillis(jwtExpiration)))
				.jwtID(UUID.randomUUID().toString())
				.build();
		SignedJWT signedJWT = new SignedJWT(
				new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
				claims);
		try {
			signedJWT.sign(new MACSigner(signingKey));
			return signedJWT.serialize();
		} catch (JOSEException exception) {
			throw new InvalidTokenException("Unable to sign JWT", exception);
		}
	}

	public String extractUsername(String token) {
		return validate(token).subject();
	}

	public TokenClaims validate(String token) {
		JWTClaimsSet claims = parseAndValidate(token);
		return new TokenClaims(
				claims.getSubject(),
				claims.getJWTID(),
				claims.getExpirationTime().toInstant());
	}

	public long getExpirationTime() {
		return jwtExpiration;
	}

	private JWTClaimsSet parseAndValidate(String token) {
		try {
			SignedJWT signedJWT = SignedJWT.parse(token);
			if (!JWSAlgorithm.HS256.equals(signedJWT.getHeader().getAlgorithm())) {
				throw new InvalidTokenException("Unsupported JWT algorithm");
			}
			if (!signedJWT.verify(new MACVerifier(signingKey))) {
				throw new InvalidTokenException("Invalid JWT signature");
			}

			JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
			Date expiration = claims.getExpirationTime();
			if (expiration == null || !expiration.after(new Date())) {
				throw new InvalidTokenException("JWT is expired or has no expiration");
			}
			if (!issuer.equals(claims.getIssuer())) {
				throw new InvalidTokenException("Invalid JWT issuer");
			}
			if (claims.getSubject() == null || claims.getJWTID() == null) {
				throw new InvalidTokenException("JWT subject and ID are required");
			}
			return claims;
		} catch (ParseException | JOSEException exception) {
			throw new InvalidTokenException("Invalid JWT", exception);
		}
	}

	public record TokenClaims(String subject, String tokenId, Instant expiresAt) {
	}
}
