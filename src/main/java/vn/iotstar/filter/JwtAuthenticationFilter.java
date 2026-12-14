package vn.iotstar.filter;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import vn.iotstar.services.JwtService;
import vn.iotstar.exception.InvalidTokenException;
import vn.iotstar.repository.RevokedAccessTokenRepository;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

	private final JwtService jwtService;
	private final UserDetailsService userDetailsService;
	private final RevokedAccessTokenRepository revokedAccessTokenRepository;

	public JwtAuthenticationFilter(
			JwtService jwtService,
			UserDetailsService userDetailsService,
			RevokedAccessTokenRepository revokedAccessTokenRepository) {
		this.jwtService = jwtService;
		this.userDetailsService = userDetailsService;
		this.revokedAccessTokenRepository = revokedAccessTokenRepository;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		String requestPath = request.getRequestURI().substring(request.getContextPath().length());
		return switch (requestPath) {
			case "/auth/signup", "/auth/login", "/auth/refresh", "/auth/logout" -> true;
			default -> false;
		};
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain) throws ServletException, IOException {
		String authorization = request.getHeader("Authorization");
		if (authorization == null || !authorization.startsWith("Bearer ")) {
			filterChain.doFilter(request, response);
			return;
		}

		String token = authorization.substring(7).trim();
		if (token.isEmpty()) {
			writeUnauthorized(response);
			return;
		}

		try {
			JwtService.TokenClaims claims = jwtService.validate(token);
			if (revokedAccessTokenRepository.existsById(claims.tokenId())) {
				writeUnauthorized(response);
				return;
			}
			if (SecurityContextHolder.getContext().getAuthentication() == null) {
				UserDetails userDetails = userDetailsService.loadUserByUsername(claims.subject());
				if (!userDetails.isEnabled() || !userDetails.isAccountNonLocked()) {
					response.sendError(HttpServletResponse.SC_FORBIDDEN);
					return;
				}
				UsernamePasswordAuthenticationToken authentication =
						new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
				authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
				SecurityContextHolder.getContext().setAuthentication(authentication);
			}
		} catch (InvalidTokenException | IllegalArgumentException | UsernameNotFoundException exception) {
			SecurityContextHolder.clearContext();
			writeUnauthorized(response);
			return;
		}
		filterChain.doFilter(request, response);
	}

	private void writeUnauthorized(HttpServletResponse response) throws IOException {
		response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.getWriter().write("{\"error\":\"Invalid or expired bearer token\"}");
	}
}
