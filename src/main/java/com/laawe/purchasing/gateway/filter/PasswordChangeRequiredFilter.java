package com.laawe.purchasing.gateway.filter;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.laawe.purchasing.common.constant.ResponseCode;
import com.laawe.purchasing.common.i18n.Translator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtClaimAccessor;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.security.Principal;
import java.util.Locale;

import static com.laawe.purchasing.gateway.constant.AppConstant.*;

@Slf4j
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
                .map(this::isPasswordChangeRequired)
                .defaultIfEmpty(false)
                .flatMap(blocked -> {
                    if (blocked) {
                        log.warn("Blocked request at gateway: password change required, path={}", path);
                        return forbidden(exchange);
                    }
                    return chain.filter(exchange);
                });
    }

    private boolean isAllowlisted(String path) {
        return path.equals(BASE_API_URL + CHANGE_PASSWORD_API)
                || path.equals(BASE_API_URL + LOGOUT_API);
    }

    private boolean isPasswordChangeRequired(Principal principal) {
        if (!(principal instanceof Authentication auth)) {
            return false;
        }
        if (auth.getPrincipal() instanceof JwtClaimAccessor jwtPrincipal) {
            Object claim = jwtPrincipal.getClaims().get(MUST_CHANGE_PASSWORD);
            return claim != null && !"false".equalsIgnoreCase(String.valueOf(claim));
        }
        if (auth instanceof AnonymousAuthenticationToken) {
            return false;
        }
        return true;
    }

    private Mono<Void> forbidden(ServerWebExchange exchange) {
        return Mono.defer(() -> {
            var response = exchange.getResponse();
            response.setStatusCode(HttpStatus.FORBIDDEN);
            response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

            var responseBody = new ErrorResponse(
                    ERROR_STATUS,
                    ResponseCode.FORBIDDEN.getCode(),
                    Translator.toLocale("response.code.must_change_password", resolveLocale(exchange))
            );

            try {
                byte[] bytes = objectMapper.writeValueAsBytes(responseBody);
                DataBuffer buffer = response.bufferFactory().wrap(bytes);

                return response.writeWith(Mono.just(buffer));
            } catch (JsonProcessingException e) {
                log.error("Failed to serialize gateway error response", e);
                return Mono.error(e);
            }
        });
    }

    private Locale resolveLocale(ServerWebExchange exchange) {
        try {
            return exchange.getRequest().getHeaders().getAcceptLanguageAsLocales()
                    .stream()
                    .findFirst()
                    .orElse(Locale.getDefault());
        } catch (IllegalArgumentException e) {
            return Locale.getDefault();
        }
    }

    @Override
    public int getOrder() {
        return 0;
    }

    private record ErrorResponse(String status, String code, String message) {}
}
