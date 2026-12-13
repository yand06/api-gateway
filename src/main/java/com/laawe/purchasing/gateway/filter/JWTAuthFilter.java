package com.laawe.purchasing.gateway.filter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.stream.Collectors;

import static com.laawe.purchasing.gateway.constant.AppConstant.*;

@Component
public class JWTAuthFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JWTAuthFilter.class);

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest sanitizedRequest = exchange.getRequest().mutate()
                .headers(headers -> {
                    headers.remove(X_USER_ID);
                    headers.remove(X_USER_NAME);
                    headers.remove(X_USER_ROLES);
                })
                .build();

        ServerWebExchange cleanExchange = exchange.mutate().request(sanitizedRequest).build();
        String path = cleanExchange.getRequest().getURI().getPath();

        if (path.equals(BASE_API_URL + LOGIN_API)
                || path.equals(BASE_API_URL + REFRESH_TOKEN_API)) {
            return chain.filter(cleanExchange);
        }

        return cleanExchange.getPrincipal()
                .cast(Authentication.class)
                .flatMap(auth -> {
                    Jwt jwt = (Jwt) auth.getPrincipal();

                    String userId = StringUtils.hasText(jwt.getClaimAsString(USER_ID))
                            ? jwt.getClaimAsString(USER_ID)
                            : auth.getName();
                    String username = StringUtils.hasText(jwt.getSubject())
                            ? jwt.getSubject()
                            : (StringUtils.hasText(jwt.getClaimAsString(USERNAME))
                                    ? jwt.getClaimAsString(USERNAME)
                                    : userId);
                    String roles = auth.getAuthorities().stream()
                            .map(GrantedAuthority::getAuthority)
                            .collect(Collectors.joining(COMMA));

                    log.debug("REQUEST FROM userId={}, username={}, roles={}, path={}", userId, username, roles, path);

                    ServerHttpRequest authenticatedRequest = cleanExchange.getRequest().mutate()
                            .headers(headers -> {
                                headers.set(X_USER_ID, userId);
                                headers.set(X_USER_NAME, username);
                                headers.set(X_USER_ROLES, roles);
                            })
                            .build();

                    return chain.filter(cleanExchange.mutate().request(authenticatedRequest).build());
                })
                .switchIfEmpty(chain.filter(cleanExchange));
    }

    @Override
    public int getOrder() {
        return -1;
    }
}
