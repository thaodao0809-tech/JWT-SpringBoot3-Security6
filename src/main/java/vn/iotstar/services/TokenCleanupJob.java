package vn.iotstar.services;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class TokenCleanupJob {

	private final TokenManagementService tokenManagementService;

	public TokenCleanupJob(TokenManagementService tokenManagementService) {
		this.tokenManagementService = tokenManagementService;
	}

	@Scheduled(cron = "${security.token.cleanup-cron:0 0 * * * *}")
	public void deleteExpiredTokens() {
		tokenManagementService.cleanupExpiredTokens();
	}
}
