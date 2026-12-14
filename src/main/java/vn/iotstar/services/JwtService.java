package vn.iotstar.services;

import java.time.Instant;
import java.util.Date;

import javax.crypto.SecretKey;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

	private final SecretKey signingKey;
	private final long jwtExpiration;
	private final String issuer;

	public JwtService(
			@Value("${security.jwt.secret-key}") String secretKey,
			@Value("${security.jwt.expiration-time}") long jwtExpiration,
			@Value("${security.jwt.issuer}") String issuer) {
		this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
		this.jwtExpiration = jwtExpiration;
		this.issuer = issuer;
	}

	public String generateToken(UserDetails userDetails) {
		Instant issuedAt = Instant.now();
		return Jwts.builder()
				.issuer(issuer)
				.subject(userDetails.getUsername())
				.issuedAt(Date.from(issuedAt))
				.expiration(Date.from(issuedAt.plusMillis(jwtExpiration)))
				.signWith(signingKey, Jwts.SIG.HS256)
				.compact();
	}

	public String extractUsername(String token) {
		return extractAllClaims(token).getSubject();
	}

	public boolean isTokenValid(String token, UserDetails userDetails) {
		Claims claims = extractAllClaims(token);
		return userDetails.getUsername().equals(claims.getSubject())
				&& issuer.equals(claims.getIssuer())
				&& claims.getExpiration().after(new Date());
	}

	public long getExpirationTime() {
		return jwtExpiration;
	}

	private Claims extractAllClaims(String token) {
		Claims claims = Jwts.parser()
				.verifyWith(signingKey)
				.build()
				.parseSignedClaims(token)
				.getPayload();
		if (!issuer.equals(claims.getIssuer()) || claims.getExpiration() == null) {
			throw new io.jsonwebtoken.JwtException("Invalid token claims");
		}
		return claims;
	}
}
