package com.laawe.purchasing.gateway.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.UUID;

import static org.mockito.Mockito.when;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@TestPropertySource(properties = {
        "secret.key=ci-test-secret-key-0123456789abcdef0123456789abcdef",
        "management.tracing.sampling.probability=0.0",
        "management.prometheus.metrics.export.enabled=true"
})
class GatewaySecurityTest {

    private static final String SECRET = "ci-test-secret-key-0123456789abcdef0123456789abcdef";

    @Autowired
    private WebTestClient webTestClient;

    @MockitoBean
    private ReactiveStringRedisTemplate redisTemplate;

    @Test
    void registerRouteRequiresAuthentication() {
        webTestClient.post()
                .uri("/api/v1/auth/user/register")
                .exchange()
                .expectStatus().isUnauthorized()
                .expectBody()
                .jsonPath("$.code").isEqualTo("07");
    }

    @Test
    void blacklistedJwtIsRejectedInSingleDecoderPass() throws Exception {
        String jti = UUID.randomUUID().toString();
        String token = signToken(jti, "johndoe", "ADMIN");
        when(redisTemplate.hasKey("BLACKLIST:" + jti)).thenReturn(Mono.just(true));

        webTestClient.get()
                .uri("/api/v1/auth/user/me")
                .header("Authorization", "Bearer " + token)
                .exchange()
                .expectStatus().isUnauthorized()
                .expectBody()
                .jsonPath("$.code").isEqualTo("07");
    }

    @Test
    void loggerRouteForbidsNonAdminRole() throws Exception {
        String jti = UUID.randomUUID().toString();
        String token = signToken(jti, "regularuser", "USER");
        when(redisTemplate.hasKey("BLACKLIST:" + jti)).thenReturn(Mono.just(false));

        webTestClient.get()
                .uri("/api/v1/logger/audit-logs")
                .header("Authorization", "Bearer " + token)
                .exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void prometheusEndpointIsPermittedForScraping() {
        webTestClient.get()
                .uri("/actuator/prometheus")
                .exchange()
                .expectStatus().isOk();
    }

    @Test
    void otherActuatorEndpointsStillRequireAuthentication() {
        webTestClient.get()
                .uri("/actuator/env")
                .exchange()
                .expectStatus().isUnauthorized();
    }

    @Test
    void fallbackEndpointReturns503GenericApiResponse() {
        webTestClient.get()
                .uri("/fallback/vendor")
                .exchange()
                .expectStatus().isEqualTo(503)
                .expectBody()
                .jsonPath("$.status").isEqualTo("ERROR")
                .jsonPath("$.code").isEqualTo("98");
    }

    private String signToken(String jti, String subject, String role) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .jwtID(jti)
                .subject(subject)
                .claim("user_id", UUID.randomUUID().toString())
                .claim("roles", role)
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 600_000))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        jwt.sign(new MACSigner(SECRET.getBytes(StandardCharsets.UTF_8)));
        return jwt.serialize();
    }
}
