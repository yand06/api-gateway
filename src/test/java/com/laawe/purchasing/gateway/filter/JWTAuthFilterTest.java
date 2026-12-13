package com.laawe.purchasing.gateway.filter;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class JWTAuthFilterTest {

    private final JWTAuthFilter filter = new JWTAuthFilter();

    @Test
    void stripsSpoofedHeadersAndInjectsAuthenticatedUserHeaders() {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "HS256")
                .subject("johndoe")
                .claim("user_id", "user-uuid-123")
                .claim("roles", "ADMIN")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        JwtAuthenticationToken auth = new JwtAuthenticationToken(
                jwt, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));

        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/auth/user/me")
                .header("X-User-ID", "spoofed-id")
                .header("X-User-Name", "spoofed-name")
                .header("X-User-Roles", "ROLE_SUPERUSER")
                .build();

        MockServerWebExchange baseExchange = MockServerWebExchange.from(request);
        ServerWebExchange exchange = baseExchange.mutate().principal(Mono.just(auth)).build();

        AtomicReference<HttpHeaders> forwarded = new AtomicReference<>();
        GatewayFilterChain chain = ex -> {
            forwarded.set(ex.getRequest().getHeaders());
            return Mono.empty();
        };

        filter.filter(exchange, chain).block();

        assertNotNull(forwarded.get());
        assertEquals("user-uuid-123", forwarded.get().getFirst("X-User-ID"));
        assertEquals("johndoe", forwarded.get().getFirst("X-User-Name"));
        assertEquals("ROLE_ADMIN", forwarded.get().getFirst("X-User-Roles"));
    }

    @Test
    void stripsSpoofedHeadersOnLoginRoute() {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/auth/user/login")
                .header("X-User-ID", "spoofed-id")
                .header("X-User-Roles", "ROLE_ADMIN")
                .build();

        MockServerWebExchange exchange = MockServerWebExchange.from(request);

        AtomicReference<HttpHeaders> forwarded = new AtomicReference<>();
        GatewayFilterChain chain = ex -> {
            forwarded.set(ex.getRequest().getHeaders());
            return Mono.empty();
        };

        filter.filter(exchange, chain).block();

        assertNotNull(forwarded.get());
        assertNull(forwarded.get().getFirst("X-User-ID"));
        assertNull(forwarded.get().getFirst("X-User-Roles"));
    }
}
