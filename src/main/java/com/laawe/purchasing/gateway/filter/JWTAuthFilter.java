package com.laawe.purchasing.gateway.filter;

import com.laawe.purchasing.common.constant.GatewayHeaders;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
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

    private final String gatewaySharedSecret;

    public JWTAuthFilter(@Value("${gateway.shared-secret:}") String gatewaySharedSecret) {
        this.gatewaySharedSecret = gatewaySharedSecret;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest sanitizedRequest = exchange.getRequest().mutate()
                .headers(headers -> {
                    headers.remove(GatewayHeaders.USER_ID);
                    headers.remove(GatewayHeaders.USER_NAME);
                    headers.remove(GatewayHeaders.USER_ROLES);
                    headers.remove(GatewayHeaders.GATEWAY_SECRET);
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
                .map(auth -> {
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
                                headers.set(GatewayHeaders.USER_ID, userId);
                                headers.set(GatewayHeaders.USER_NAME, username);
                                headers.set(GatewayHeaders.USER_ROLES, roles);
                                if (StringUtils.hasText(gatewaySharedSecret)) {
                                    headers.set(GatewayHeaders.GATEWAY_SECRET, gatewaySharedSecret);
                                }
                            })
                            .build();

                    return cleanExchange.mutate().request(authenticatedRequest).build();
                })
                .defaultIfEmpty(cleanExchange)
                .flatMap(chain::filter);
    }

    @Override
    public int getOrder() {
        return -1;
    }
}
