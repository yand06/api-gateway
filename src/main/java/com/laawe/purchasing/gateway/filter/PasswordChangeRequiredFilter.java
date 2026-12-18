package com.laawe.purchasing.gateway.filter;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.laawe.purchasing.common.constant.ResponseCode;
import com.laawe.purchasing.common.i18n.Translator;
import lombok.RequiredArgsConstructor;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Locale;

import static com.laawe.purchasing.gateway.constant.AppConstant.*;

@Component
@RequiredArgsConstructor
public class PasswordChangeRequiredFilter implements GlobalFilter, Ordered {

    private final ObjectMapper objectMapper;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();
        if (isAllowlisted(path)) {
            return chain.filter(exchange);
        }
        return exchange.getPrincipal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .map(auth -> Boolean.TRUE.equals(
                        auth.getToken().getClaimAsBoolean(MUST_CHANGE_PASSWORD)))
                .defaultIfEmpty(false)
                .flatMap(mustChangePassword -> mustChangePassword
                        ? forbidden(exchange)
                        : chain.filter(exchange));
    }

    private boolean isAllowlisted(String path) {
        return path.equals(BASE_API_URL + CHANGE_PASSWORD_API)
                || path.equals(BASE_API_URL + LOGOUT_API);
    }

    private Mono<Void> forbidden(ServerWebExchange exchange) {
        return Mono.defer(() -> {
            var response = exchange.getResponse();
            response.setStatusCode(HttpStatus.FORBIDDEN);
            response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

            Locale userLocale = exchange.getRequest().getHeaders().getAcceptLanguageAsLocales()
                    .stream()
                    .findFirst()
                    .orElse(Locale.getDefault());
            var responseBody = new ErrorResponse(
                    ERROR_STATUS,
                    ResponseCode.FORBIDDEN.getCode(),
                    Translator.toLocale("response.code.must_change_password", userLocale)
            );

            try {
                byte[] bytes = objectMapper.writeValueAsBytes(responseBody);
                DataBuffer buffer = response.bufferFactory().wrap(bytes);

                return response.writeWith(Mono.just(buffer));
            } catch (JsonProcessingException e) {
                return Mono.error(e);
            }
        });
    }

    @Override
    public int getOrder() {
        return 0;
    }

    private record ErrorResponse(String status, String code, String message) {}
}
