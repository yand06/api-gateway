package com.laawe.purchasing.gateway.filter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.laawe.purchasing.common.i18n.Translator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpResponse;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class PasswordChangeRequiredFilterTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    private final PasswordChangeRequiredFilter filter =
            new PasswordChangeRequiredFilter(objectMapper);

    private final AtomicInteger invocations = new AtomicInteger();

    private final GatewayFilterChain chain = ex -> Mono.defer(() -> {
        invocations.incrementAndGet();
        return Mono.empty();
    });

    private Locale originalDefaultLocale;

    @BeforeEach
    void setUp() {
        originalDefaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.ENGLISH);

        ResourceBundleMessageSource messageSource = new ResourceBundleMessageSource();
        messageSource.setBasename("language.messages");
        messageSource.setDefaultEncoding("UTF-8");
        new Translator(messageSource);
    }

    @AfterEach
    void tearDown() {
        Locale.setDefault(originalDefaultLocale);
    }

    @Test
    void runsAtOrderZero() {
        assertEquals(0, filter.getOrder());
    }

    @Test
    void flaggedTokenIsBlockedOnProtectedRoute() throws Exception {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders").build(), true);

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals(MediaType.APPLICATION_JSON, exchange.getResponse().getHeaders().getContentType());
        JsonNode body = responseBody(exchange);
        assertEquals("ERROR", body.get("status").asText());
        assertEquals("06", body.get("code").asText());
        assertEquals("Password change required before continuing", body.get("message").asText());
        assertEquals(0, invocations.get());
    }

    @Test
    void flaggedTokenCanChangePassword() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.post("/api/v1/auth/user/me/change-password").build(), true);

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void flaggedTokenCanLogout() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.post("/api/v1/auth/user/logout").build(), true);

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void flaggedTokenIsBlockedOnOtherAuthRoute() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.post("/api/v1/auth/user/me").build(), true);

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals(0, invocations.get());
    }

    @Test
    void unflaggedTokenPassesProtectedRoute() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders").build(), false);

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void jwtWithoutMustChangePasswordClaimPasses() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders").build(),
                baseJwtBuilder().claim("user_id", "user-uuid-123").build(),
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void nonBooleanMustChangePasswordClaimIsTreatedAsFlagged() {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders").build(),
                baseJwtBuilder().claim("must_change_password", "yes").build(),
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals(0, invocations.get());
    }

    @Test
    void nonJwtAuthenticatedPrincipalIsBlocked() {
        Authentication auth = new UsernamePasswordAuthenticationToken(
                "johndoe", "secret", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        ServerWebExchange exchange = exchangeWithPrincipal(
                MockServerHttpRequest.get("/api/v1/purchasing/orders").build(), auth);

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals(0, invocations.get());
    }

    @Test
    void anonymousPrincipalPassesPublicRoute() {
        Authentication auth = new AnonymousAuthenticationToken(
                "anonymous-key", "anonymousUser",
                List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS")));
        ServerWebExchange exchange = exchangeWithPrincipal(
                MockServerHttpRequest.get("/api/v1/auth/user/login").build(), auth);

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void unauthenticatedPublicRoutePasses() {
        ServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/auth/user/login").build());

        filter.filter(exchange, chain).block();

        assertEquals(1, invocations.get());
        assertNull(exchange.getResponse().getStatusCode());
    }

    @Test
    void flaggedTokenReturnsIndonesianMessageForIndonesianLocale() throws Exception {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders")
                        .header(HttpHeaders.ACCEPT_LANGUAGE, "id")
                        .build(),
                true);

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals("Kata sandi wajib diubah sebelum melanjutkan",
                responseBody(exchange).get("message").asText());
        assertEquals(0, invocations.get());
    }

    @Test
    void malformedAcceptLanguageFallsBackToDefaultLocale() throws Exception {
        ServerWebExchange exchange = authenticatedExchange(
                MockServerHttpRequest.get("/api/v1/purchasing/orders")
                        .header(HttpHeaders.ACCEPT_LANGUAGE, "en;q=abc")
                        .build(),
                true);

        filter.filter(exchange, chain).block();

        assertEquals(HttpStatus.FORBIDDEN, exchange.getResponse().getStatusCode());
        assertEquals("Password change required before continuing",
                responseBody(exchange).get("message").asText());
        assertEquals(0, invocations.get());
    }

    private ServerWebExchange authenticatedExchange(
            MockServerHttpRequest request,
            boolean mustChangePassword) {
        Jwt jwt = baseJwtBuilder()
                .claim("user_id", "user-uuid-123")
                .claim("must_change_password", mustChangePassword)
                .build();
        return authenticatedExchange(request, jwt, List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
    }

    private ServerWebExchange authenticatedExchange(
            MockServerHttpRequest request,
            Jwt jwt,
            List<GrantedAuthority> authorities) {
        return exchangeWithPrincipal(request, new JwtAuthenticationToken(jwt, authorities));
    }

    private ServerWebExchange exchangeWithPrincipal(
            MockServerHttpRequest request,
            Authentication auth) {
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

    private JsonNode responseBody(ServerWebExchange exchange) throws Exception {
        MockServerHttpResponse response = (MockServerHttpResponse) exchange.getResponse();
        String body = response.getBodyAsString().block();
        assertNotNull(body);
        return objectMapper.readTree(body);
    }
}
