package com.laawe.purchasing.gateway.controller;

import com.laawe.purchasing.common.constant.ResponseCode;
import com.laawe.purchasing.common.response.GenericApiResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

@Slf4j
@RestController
public class FallbackController {

    @RequestMapping("/fallback/{service}")
    public Mono<ResponseEntity<GenericApiResponse<Object>>> fallback(@PathVariable String service) {
        log.warn("Circuit breaker fallback triggered for service={}", service);
        return Mono.just(
                ResponseEntity.status(ResponseCode.SERVICE_UNAVAILABLE.getHttpStatus())
                        .body(GenericApiResponse.error(ResponseCode.SERVICE_UNAVAILABLE))
        );
    }
}
