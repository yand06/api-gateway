package com.laawe.purchasing.gateway.filter;

import com.laawe.purchasing.common.constant.WebSocketTicketConstants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

/**
 * Rejects WebSocket handshakes with an unusable ticket before the 101 upgrade is answered.
 * The check is non-destructive (EXISTS); notification-service still consumes the ticket
 * atomically with GETDEL, so the ticket remains single-use.
 * Concurrent handshakes carrying the same valid ticket can pass this gateway pre-check
 * before the first GETDEL lands; notification-service rejects already-consumed tickets,
 * keeping the ticket single-use.
 */
@Component
@Slf4j
public class WebSocketTicketFilter extends AbstractGatewayFilterFactory<WebSocketTicketFilter.Config> {

    private final ReactiveStringRedisTemplate redisTemplate;

    public WebSocketTicketFilter(ReactiveStringRedisTemplate redisTemplate) {
        super(Config.class);
        this.redisTemplate = redisTemplate;
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            String ticket = UriComponentsBuilder.fromUri(exchange.getRequest().getURI())
                    .build().getQueryParams().getFirst("ticket");
            if (!StringUtils.hasText(ticket)) {
                log.warn("WEBSOCKET HANDSHAKE REJECTED AT GATEWAY: MISSING TICKET");
                exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                return exchange.getResponse().setComplete();
            }
            String key = WebSocketTicketConstants.TICKET_KEY_PREFIX + ticket;
            return redisTemplate.hasKey(key)
                    .onErrorResume(ex -> {
                        log.error("WEBSOCKET HANDSHAKE REJECTED AT GATEWAY: TICKET STORE UNAVAILABLE --- {}",
                                ex.getMessage());
                        exchange.getResponse().setStatusCode(HttpStatus.SERVICE_UNAVAILABLE);
                        return exchange.getResponse().setComplete().then(Mono.just(false));
                    })
                    .flatMap(exists -> {
                        if (!Boolean.TRUE.equals(exists)) {
                            log.warn("WEBSOCKET HANDSHAKE REJECTED AT GATEWAY: UNKNOWN OR EXPIRED TICKET");
                            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                            return exchange.getResponse().setComplete().then(Mono.just(false));
                        }
                        return chain.filter(exchange).then(Mono.just(true));
                    })
                    .then();
        };
    }

    public static class Config {
    }
}
