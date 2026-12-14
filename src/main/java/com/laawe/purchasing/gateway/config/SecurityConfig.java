package com.laawe.purchasing.gateway.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.util.StringUtils;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import reactor.core.publisher.Mono;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import static com.laawe.purchasing.gateway.constant.AppConstant.*;

@Slf4j
@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Value("${secret.key}")
    private String jwtSecretKey;

    @Value("${cors.allowed-origins:http://localhost:3000,http://127.0.0.1:3000}")
    private List<String> allowedOrigins;

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(
            ServerHttpSecurity http,
            GatewayAuthenticationEntryPoint entryPoint,
            ReactiveJwtDecoder jwtDecoder,
            Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter
    ) {
        return http
                .cors(Customizer.withDefaults())
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .authorizeExchange(exchange -> exchange
                        .pathMatchers(
                                BASE_API_URL + LOGIN_API,
                                BASE_API_URL + REFRESH_TOKEN_API
                        ).permitAll()
                        .pathMatchers(
                                "/actuator/health/**",
                                "/actuator/prometheus",
                                "/fallback/**",
                                "/swagger-ui.html",
                                "/swagger-ui/**",
                                "/v3/api-docs/**",
                                "/webjars/**"
                        ).permitAll()
                        .pathMatchers("/ws/notifications").permitAll()
                        .pathMatchers("/api/v1/logger/**").hasAnyRole("ADMIN", "SUPERUSER")
                        .anyExchange().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .jwtDecoder(jwtDecoder)
                                .jwtAuthenticationConverter(jwtAuthenticationConverter)
                        )
                        .authenticationEntryPoint(entryPoint)
                )
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(entryPoint)
                )
                .build();
    }

    @Bean
    public Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Object rolesClaim = jwt.getClaim("roles");
            if (rolesClaim == null) {
                return List.of();
            }
            Collection<String> roleNames;
            if (rolesClaim instanceof Collection<?> collection) {
                roleNames = collection.stream().map(Object::toString).toList();
            } else {
                roleNames = Arrays.stream(rolesClaim.toString().split("[,\\s]+"))
                        .filter(StringUtils::hasText)
                        .toList();
            }
            return roleNames.stream()
                    .map(String::trim)
                    .filter(StringUtils::hasText)
                    .map(role -> role.startsWith("ROLE_") ? role : "ROLE_" + role.toUpperCase(Locale.ROOT))
                    .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toList());
        });
        return new ReactiveJwtAuthenticationConverterAdapter(converter);
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(allowedOrigins);
        configuration.setAllowedMethods(Arrays.asList(
                GET_HTTP_METHOD,
                POST_HTTP_METHOD,
                PUT_HTTP_METHOD,
                DELETE_HTTP_METHOD,
                OPTIONS_HTTP_METHOD,
                PATCH_HTTP_METHOD
        ));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }

    @Bean
    public ReactiveJwtDecoder jwtDecoder(ReactiveStringRedisTemplate redisTemplate) {
        SecretKeySpec secretKeySpec = new SecretKeySpec(jwtSecretKey.getBytes(StandardCharsets.UTF_8), ALGORITHM);
        NimbusReactiveJwtDecoder delegate = NimbusReactiveJwtDecoder.withSecretKey(secretKeySpec).build();

        return token -> delegate.decode(token)
                .flatMap(jwt -> {
                    String jti = jwt.getId();
                    if (!StringUtils.hasText(jti)) {
                        return Mono.just(jwt);
                    }
                    return redisTemplate.hasKey(BL_PREFIX + jti)
                            .flatMap(isBlacklisted -> {
                                if (Boolean.TRUE.equals(isBlacklisted)) {
                                    log.warn("Blocked blacklisted JWT jti={}", jti);
                                    return Mono.error(new BadJwtException("Token has been blacklisted"));
                                }
                                return Mono.just(jwt);
                            })
                            .onErrorMap(ex -> !(ex instanceof JwtException), ex -> {
                                log.error("Redis blacklist check failed for jti={}: {}", jti, ex.getMessage());
                                return new JwtException("Unable to verify token revocation status", ex);
                            });
                });
    }
}
