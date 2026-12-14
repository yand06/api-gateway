package com.laawe.purchasing.gateway.filter;

import com.laawe.purchasing.common.constant.GatewayHeaders;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class JWTAuthFilterTest {

    private static final String GATEWAY_SECRET = "trusted-gateway-secret";

    private final JWTAuthFilter filter = new JWTAuthFilter(GATEWAY_SECRET);

    @Test
    void stripsSpoofedHeadersAndInjectsAuthenticatedUserHeaders() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header(GatewayHeaders.USER_ID, "spoofed-id")
                        .header(GatewayHeaders.USER_NAME, "spoofed-name")
                        .header(GatewayHeaders.USER_ROLES, "ROLE_SUPERUSER")
                        .header(GatewayHeaders.GATEWAY_SECRET, "spoofed-secret")
                        .build());

        HttpHeaders forwarded = forward(exchange);

        assertEquals("user-uuid-123", forwarded.getFirst(GatewayHeaders.USER_ID));
        assertEquals("johndoe", forwarded.getFirst(GatewayHeaders.USER_NAME));
        assertEquals("ROLE_ADMIN", forwarded.getFirst(GatewayHeaders.USER_ROLES));
        assertEquals(GATEWAY_SECRET, forwarded.getFirst(GatewayHeaders.GATEWAY_SECRET));
    }

    @Test
    void replacesDuplicateSpoofedGatewayHeadersWithSingleTrustedValues() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header(GatewayHeaders.USER_ID, "spoofed-id-1", "spoofed-id-2")
                        .header(GatewayHeaders.USER_NAME, "spoofed-name-1", "spoofed-name-2")
                        .header(GatewayHeaders.USER_ROLES, "ROLE_SUPERUSER", "ROLE_ADMIN")
                        .header(GatewayHeaders.GATEWAY_SECRET, "spoofed-secret-1", "spoofed-secret-2")
                        .build());

        HttpHeaders forwarded = forward(exchange);

        assertEquals(List.of("user-uuid-123"), forwarded.get(GatewayHeaders.USER_ID));
        assertEquals(List.of("johndoe"), forwarded.get(GatewayHeaders.USER_NAME));
        assertEquals(List.of("ROLE_ADMIN"), forwarded.get(GatewayHeaders.USER_ROLES));
        assertEquals(List.of(GATEWAY_SECRET), forwarded.get(GatewayHeaders.GATEWAY_SECRET));
    }

    @Test
    void stripsGatewayHeadersRegardlessOfClientCasing() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header("x-user-id", "spoofed-id")
                        .header("x-user-name", "spoofed-name")
                        .header("x-user-roles", "ROLE_SUPERUSER")
                        .header("x-gateway-secret", "spoofed-secret")
                        .build());

        HttpHeaders forwarded = forward(exchange);

        assertEquals(List.of("user-uuid-123"), forwarded.get(GatewayHeaders.USER_ID));
        assertEquals(List.of("johndoe"), forwarded.get(GatewayHeaders.USER_NAME));
        assertEquals(List.of("ROLE_ADMIN"), forwarded.get(GatewayHeaders.USER_ROLES));
        assertEquals(List.of(GATEWAY_SECRET), forwarded.get(GatewayHeaders.GATEWAY_SECRET));
    }

    @Test
    void stripsSpoofedHeadersOnLoginRoute() {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/auth/user/login")
                .header(GatewayHeaders.USER_ID, "spoofed-id")
                .header(GatewayHeaders.USER_NAME, "spoofed-name")
                .header(GatewayHeaders.USER_ROLES, "ROLE_ADMIN")
                .header(GatewayHeaders.GATEWAY_SECRET, "spoofed-secret")
                .build();

        HttpHeaders forwarded = forward(MockServerWebExchange.from(request));

        assertNull(forwarded.getFirst(GatewayHeaders.USER_ID));
        assertNull(forwarded.getFirst(GatewayHeaders.USER_NAME));
        assertNull(forwarded.getFirst(GatewayHeaders.USER_ROLES));
        assertNull(forwarded.getFirst(GatewayHeaders.GATEWAY_SECRET));
    }

    @Test
    void doesNotSetGatewaySecretWhenNotConfigured() {
        JWTAuthFilter filterWithoutSecret = new JWTAuthFilter("");
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header(GatewayHeaders.GATEWAY_SECRET, "spoofed-secret")
                        .build());

        HttpHeaders forwarded = forward(filterWithoutSecret, exchange);

        assertNull(forwarded.getFirst(GatewayHeaders.GATEWAY_SECRET));
        assertEquals("user-uuid-123", forwarded.getFirst(GatewayHeaders.USER_ID));
    }

    @Test
    void invokesChainExactlyOnceForAuthenticatedRequest() {
        AtomicInteger invocations = new AtomicInteger();
        GatewayFilterChain chain = ex -> Mono.defer(() -> {
            invocations.incrementAndGet();
            return Mono.empty();
        });

        filter.filter(authenticatedExchange(
                        MockServerHttpRequest.get("/api/v1/auth/user/me").build()), chain)
                .block();

        assertEquals(1, invocations.get());
    }

    @Test
    void invokesChainExactlyOnceForUnauthenticatedRequest() {
        AtomicInteger invocations = new AtomicInteger();
        GatewayFilterChain chain = ex -> Mono.defer(() -> {
            invocations.incrementAndGet();
            return Mono.empty();
        });

        filter.filter(MockServerWebExchange.from(
                        MockServerHttpRequest.get("/api/v1/auth/user/me").build()), chain)
                .block();

        assertEquals(1, invocations.get());
    }

    @Test
    void forwardsUnauthenticatedNonLoginRequestWithoutIdentityHeaders() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header(GatewayHeaders.USER_ID, "spoofed-id")
                        .header(GatewayHeaders.USER_NAME, "spoofed-name")
                        .header(GatewayHeaders.USER_ROLES, "ROLE_ADMIN")
                        .build());

        HttpHeaders forwarded = forward(exchange);

        assertNull(forwarded.getFirst(GatewayHeaders.USER_ID));
        assertNull(forwarded.getFirst(GatewayHeaders.USER_NAME));
        assertNull(forwarded.getFirst(GatewayHeaders.USER_ROLES));
        assertNull(forwarded.getFirst(GatewayHeaders.GATEWAY_SECRET));
    }

    @Test
    void fallsBackToAuthenticationNameWhenUserIdClaimMissing() {
        Jwt jwt = baseJwtBuilder().build();
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me").build(),
                jwt,
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));

        HttpHeaders forwarded = forward(exchange);

        assertEquals("johndoe", forwarded.getFirst(GatewayHeaders.USER_ID));
        assertEquals("johndoe", forwarded.getFirst(GatewayHeaders.USER_NAME));
    }

    @Test
    void setsEmptyRolesHeaderWhenNoAuthorities() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me").build(),
                baseJwtBuilder().claim("user_id", "user-uuid-123").build(),
                List.of());

        HttpHeaders forwarded = forward(exchange);

        assertEquals("", forwarded.getFirst(GatewayHeaders.USER_ROLES));
    }

    @Test
    void joinsMultipleRolesInOrder() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me").build(),
                baseJwtBuilder().claim("user_id", "user-uuid-123").build(),
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_SUPERUSER")));

        HttpHeaders forwarded = forward(exchange);

        assertEquals("ROLE_ADMIN,ROLE_SUPERUSER", forwarded.getFirst(GatewayHeaders.USER_ROLES));
    }

    @Test
    void blankGatewaySecretStillPropagatesIdentityHeadersButNotSecret() {
        JWTAuthFilter filterWithBlankSecret = new JWTAuthFilter("   ");
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/auth/user/me")
                        .header(GatewayHeaders.GATEWAY_SECRET, "spoofed-secret")
                        .build());

        HttpHeaders forwarded = forward(filterWithBlankSecret, exchange);

        assertNull(forwarded.getFirst(GatewayHeaders.GATEWAY_SECRET));
        assertEquals("user-uuid-123", forwarded.getFirst(GatewayHeaders.USER_ID));
        assertEquals("johndoe", forwarded.getFirst(GatewayHeaders.USER_NAME));
        assertEquals("ROLE_ADMIN", forwarded.getFirst(GatewayHeaders.USER_ROLES));
    }

    private ServerWebExchange authenticatedExchange(MockServerHttpRequest request) {
        Jwt jwt = baseJwtBuilder()
                .claim("user_id", "user-uuid-123")
                .claim("roles", "ADMIN")
                .build();
        return authenticatedExchange(request, jwt, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
    }

    private ServerWebExchange authenticatedExchange(
            MockServerHttpRequest request,
            Jwt jwt,
            List<GrantedAuthority> authorities) {
        JwtAuthenticationToken auth = new JwtAuthenticationToken(jwt, authorities);

        return MockServerWebExchange.from(request)
                .mutate().principal(Mono.just(auth)).build();
    }

    private Jwt.Builder baseJwtBuilder() {
        return Jwt.withTokenValue("tok")
                .header("alg", "HS256")
                .subject("johndoe")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600));
    }

    private HttpHeaders forward(ServerWebExchange exchange) {
        return forward(filter, exchange);
    }

    private HttpHeaders forward(JWTAuthFilter filterToRun, ServerWebExchange exchange) {
        AtomicReference<HttpHeaders> forwarded = new AtomicReference<>();
        GatewayFilterChain chain = ex -> {
            forwarded.set(ex.getRequest().getHeaders());
            return Mono.empty();
        };

        filterToRun.filter(exchange, chain).block();

        assertNotNull(forwarded.get());
        return forwarded.get();
    }
}
