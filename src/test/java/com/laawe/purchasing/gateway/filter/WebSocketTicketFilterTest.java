package com.laawe.purchasing.gateway.filter;

import com.laawe.purchasing.common.constant.WebSocketTicketConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class WebSocketTicketFilterTest {

    @Mock
    private ReactiveStringRedisTemplate redisTemplate;

    private WebSocketTicketFilter filter;

    private GatewayFilter gatewayFilter;

    @Mock
    private GatewayFilterChain chain;

    @BeforeEach
    void setUp() {
        filter = new WebSocketTicketFilter(redisTemplate);
        gatewayFilter = filter.apply(new WebSocketTicketFilter.Config());
    }

    @Test
    void missingTicketIsRejectedWithUnauthorized() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws/notifications").build());

        gatewayFilter.filter(exchange, chain).block();

        assertEquals(HttpStatus.UNAUTHORIZED, exchange.getResponse().getStatusCode());
        verify(chain, never()).filter(exchange);
    }

    @Test
    void unknownTicketIsRejectedWithUnauthorized() {
        when(redisTemplate.hasKey(WebSocketTicketConstants.TICKET_KEY_PREFIX + "bad-ticket"))
                .thenReturn(Mono.just(false));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws/notifications?ticket=bad-ticket").build());

        gatewayFilter.filter(exchange, chain).block();

        assertEquals(HttpStatus.UNAUTHORIZED, exchange.getResponse().getStatusCode());
        verify(chain, never()).filter(exchange);
    }

    @Test
    void redisFailureIsRejectedWithServiceUnavailable() {
        when(redisTemplate.hasKey(anyString()))
                .thenReturn(Mono.error(new IllegalStateException("redis down")));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws/notifications?ticket=any").build());

        gatewayFilter.filter(exchange, chain).block();

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, exchange.getResponse().getStatusCode());
        verify(chain, never()).filter(exchange);
    }

    @Test
    void validTicketIsForwardedOnce() {
        when(redisTemplate.hasKey(WebSocketTicketConstants.TICKET_KEY_PREFIX + "good-ticket"))
                .thenReturn(Mono.just(true));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws/notifications?ticket=good-ticket").build());
        when(chain.filter(exchange)).thenReturn(Mono.empty());

        StepVerifier.create(gatewayFilter.filter(exchange, chain)).verifyComplete();

        verify(chain).filter(exchange);
    }

    @Test
    void downstreamFilterErrorPropagatesWithout503() {
        when(redisTemplate.hasKey(WebSocketTicketConstants.TICKET_KEY_PREFIX + "good-ticket"))
                .thenReturn(Mono.just(true));
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws/notifications?ticket=good-ticket").build());
        when(chain.filter(exchange)).thenReturn(Mono.error(new IllegalStateException("downstream boom")));

        StepVerifier.create(gatewayFilter.filter(exchange, chain))
                .expectError(IllegalStateException.class)
                .verify();

        assertEquals(null, exchange.getResponse().getStatusCode());
    }
}
