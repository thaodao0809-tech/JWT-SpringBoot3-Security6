package vn.iotstar.repository;

import java.time.Instant;

import org.springframework.data.jpa.repository.JpaRepository;

import vn.iotstar.entity.RevokedAccessToken;

public interface RevokedAccessTokenRepository extends JpaRepository<RevokedAccessToken, String> {

	long deleteByExpiresAtBefore(Instant instant);
}
