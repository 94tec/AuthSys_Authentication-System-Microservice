package com.techStack.authSys.payment.controller;

import com.techStack.authSys.payment.config.MpesaConfig;
import com.techStack.authSys.payment.service.MpesaCallbackInboxService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/**
 * Receives Safaricom's STK result at /api/payments/mpesa/callback/{secret}.
 *
 * Daraja callbacks are unsigned, so three layers protect this endpoint:
 *   1. an unguessable secret in the URL (register the full URL with Daraja as the callback URL),
 *   2. an IP allowlist for Safaricom ranges at the reverse proxy,
 *   3. most important: the body is only a HINT. It is stored in the inbox and the money is
 *      settled only after Daraja itself confirms the result through STK Query.
 *
 * We acknowledge with 200 only after the payload is durably stored; if storing fails we answer 503.
 */
@Slf4j
@RestController
@RequestMapping("/api/payments/mpesa")
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
@Tag(name = "M-Pesa Callback", description = "Safaricom STK callback receiver, no user auth")
public class MpesaCallbackController {

    private static final int MAX_BODY_CHARS = 20_000;
    private static final Map<String, Object> ACK = Map.of("ResultCode", 0, "ResultDesc", "Accepted");

    private final MpesaCallbackInboxService inboxService;
    private final MpesaConfig mpesaConfig;

    @PostMapping("/callback/{secret}")
    @Operation(summary = "M-Pesa STK callback, called by Safaricom only")
    public Mono<ResponseEntity<Map<String, Object>>> handleCallback(
            @PathVariable String secret,
            @RequestBody String rawBody) {

        String expected = mpesaConfig.getCallbackSecret();
        if (expected == null || expected.isBlank()) {
            log.error("payments.mpesa.callback-secret is not configured; refusing M-Pesa callbacks");
            return respond(HttpStatus.SERVICE_UNAVAILABLE);
        }
        if (!MessageDigest.isEqual(
                secret.getBytes(StandardCharsets.UTF_8), expected.getBytes(StandardCharsets.UTF_8))) {
            log.warn("M-Pesa callback rejected: wrong secret");
            return respond(HttpStatus.NOT_FOUND);
        }
        if (rawBody == null || rawBody.isBlank() || rawBody.length() > MAX_BODY_CHARS) {
            log.warn("M-Pesa callback rejected: empty or oversized body");
            return respond(HttpStatus.BAD_REQUEST);
        }

        return inboxService.store(rawBody)
                .thenReturn(ResponseEntity.ok(ACK))
                .onErrorResume(e -> {
                    log.error("Could not persist M-Pesa callback", e);
                    return respond(HttpStatus.SERVICE_UNAVAILABLE);
                });
    }

    private static Mono<ResponseEntity<Map<String, Object>>> respond(HttpStatus status) {
        return Mono.just(ResponseEntity.status(status).build());
    }
}