package com.techStack.authSys.payment.service;

import com.techStack.authSys.payment.config.MpesaConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Map;

import static com.techStack.authSys.common.util.HelperUtils.maskPhone;

/**
 * Safaricom Daraja integration (STK push + status query).
 *
 * OFF by default. The platform currently takes payments manually (bank transfer /
 * paybill proof verified by staff). Enable only when you deliberately go live with
 * the gateway:  payments.mpesa.enabled=true
 *
 * Everything that depends on this bean (PaymentService, PaymentController,
 * MpesaCallbackController, MpesaConfig) carries the same condition.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaService {

    private static final ZoneId NAIROBI = ZoneId.of("Africa/Nairobi");
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private final MpesaConfig mpesaConfig;
    private final WebClient webClient;

    /** Immutable, swapped atomically through a volatile field: safe across threads. */
    private record Token(String value, Instant expiresAt) {
        boolean usable() {
            return Instant.now().isBefore(expiresAt.minusSeconds(60));
        }
    }

    private volatile Token token;

    // ── OAuth ────────────────────────────────────────────────────────────────

    public Mono<String> getAccessToken() {
        Token current = token;
        if (current != null && current.usable()) {
            return Mono.just(current.value());
        }

        String credentials = mpesaConfig.getConsumerKey() + ":" + mpesaConfig.getConsumerSecret();
        String basicAuth = Base64.getEncoder()
                .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));

        return webClient.get()
                .uri(mpesaConfig.getAuthUrl())
                .header(HttpHeaders.AUTHORIZATION, "Basic " + basicAuth)
                .retrieve()
                .bodyToMono(MAP_TYPE)
                .timeout(Duration.ofSeconds(20))
                .map(body -> {
                    String value = String.valueOf(body.get("access_token"));
                    long expiresIn = Long.parseLong(String.valueOf(body.get("expires_in")));
                    this.token = new Token(value, Instant.now().plusSeconds(expiresIn));
                    log.debug("M-Pesa token refreshed, expires in {}s", expiresIn);
                    return value;
                })
                .doOnError(e -> log.error("Failed to fetch M-Pesa token: {}", e.getMessage()));
    }

    // ── STK push ─────────────────────────────────────────────────────────────

    public Mono<Map<String, Object>> initiateStkPush(
            String phoneNumber, BigDecimal amount, String reference, String description) {

        return getAccessToken().flatMap(accessToken -> {
            String timestamp = ZonedDateTime.now(NAIROBI).format(STAMP);

            // Daraja takes whole shillings. Round UP so a customer is never undercharged.
            long wholeAmount = amount.setScale(0, RoundingMode.UP).longValueExact();

            Map<String, Object> body = Map.ofEntries(
                    Map.entry("BusinessShortCode", mpesaConfig.getShortcode()),
                    Map.entry("Password", generatePassword(timestamp)),
                    Map.entry("Timestamp", timestamp),
                    Map.entry("TransactionType", mpesaConfig.getTransactionType()),
                    Map.entry("Amount", wholeAmount),
                    Map.entry("PartyA", phoneNumber),
                    Map.entry("PartyB", mpesaConfig.getShortcode()),
                    Map.entry("PhoneNumber", phoneNumber),
                    Map.entry("CallBackURL", mpesaConfig.getCallbackUrl()),
                    Map.entry("AccountReference", truncate(reference, 12)),
                    Map.entry("TransactionDesc",
                            truncate(description != null ? description : "Tour Booking", 13)));

            log.info("STK push: phone={} amount={} ref={} env={}",
                    maskPhone(phoneNumber), wholeAmount, reference, mpesaConfig.getEnvironment());

            return webClient.post()
                    .uri(mpesaConfig.getStkPushUrl())
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(body)
                    .retrieve()
                    .bodyToMono(MAP_TYPE)
                    .timeout(Duration.ofSeconds(25))
                    .doOnSuccess(resp -> log.info("STK push accepted: {}", summarise(resp)))
                    .doOnError(e -> log.error("STK push failed: {}", e.getMessage()));
        });
    }

    // ── STK query ────────────────────────────────────────────────────────────

    /**
     * Asks Safaricom directly what happened to a push. Callbacks are not signed,
     * so this query (not the callback body) is the source of truth.
     */
    public Mono<Map<String, Object>> queryStkStatus(String checkoutRequestId) {
        return getAccessToken().flatMap(accessToken -> {
            String timestamp = ZonedDateTime.now(NAIROBI).format(STAMP);

            Map<String, Object> body = Map.of(
                    "BusinessShortCode", mpesaConfig.getShortcode(),
                    "Password", generatePassword(timestamp),
                    "Timestamp", timestamp,
                    "CheckoutRequestID", checkoutRequestId);

            return webClient.post()
                    .uri(mpesaConfig.getStkQueryUrl())
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .bodyValue(body)
                    .retrieve()
                    .bodyToMono(MAP_TYPE)
                    .timeout(Duration.ofSeconds(20))
                    .doOnError(e -> log.error("STK query failed: {}", e.getMessage()));
        });
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private String generatePassword(String timestamp) {
        String raw = mpesaConfig.getShortcode() + mpesaConfig.getPasskey() + timestamp;
        return Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) return "";
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }

    /** Log only the fields needed to trace a request, not the whole response. */
    private static String summarise(Map<String, Object> resp) {
        if (resp == null) return "null";
        return "ResponseCode=" + resp.get("ResponseCode")
                + " CheckoutRequestID=" + resp.get("CheckoutRequestID");
    }

    private Mono<Map<String, Object>> read(WebClient.ResponseSpec spec, String op) {
        return spec
                .onStatus(s -> s.isError(), r -> r.bodyToMono(String.class).defaultIfEmpty("")
                        .flatMap(b -> {
                            log.error("Daraja {} failed: HTTP {} body={}", op, r.statusCode().value(), b);
                            return Mono.error(new IllegalStateException(
                                    "Daraja " + op + " failed: HTTP " + r.statusCode().value()));
                        }))
                .bodyToMono(MAP_TYPE);
    }
}