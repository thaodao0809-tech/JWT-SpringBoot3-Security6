package vn.iotstar.entity;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "revoked_access_tokens")
public class RevokedAccessToken {

	@Id
	@Column(name = "jti", nullable = false, unique = true, length = 36)
	private String jti;

	@Column(name = "expires_at", nullable = false)
	private Instant expiresAt;

	protected RevokedAccessToken() {
	}

	public RevokedAccessToken(String jti, Instant expiresAt) {
		this.jti = jti;
		this.expiresAt = expiresAt;
	}

	public String getJti() {
		return jti;
	}

	public Instant getExpiresAt() {
		return expiresAt;
	}
}
