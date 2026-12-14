package vn.iotstar.exception;

public class RefreshTokenReuseException extends InvalidTokenException {

	public RefreshTokenReuseException() {
		super("Refresh token reuse detected");
	}
}
