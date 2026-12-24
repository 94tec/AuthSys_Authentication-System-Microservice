package com.techStack.authSys.payment.fx;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Converts a foreign-currency amount to whole KES for an M-Pesa prompt.
 *
 * - Rates come from ExchangeRate-API (open endpoint, or the keyed one when payments.fx.api-key is set).
 * - A rate is cached for payments.fx.cache-ttl; concurrent requests share one provider call.
 * - If the provider fails, the last good rate is used for up to payments.fx.max-stale, then conversion
 *   stops (fails closed) rather than guessing a price.
 * - A rate that jumps too far from the previous one, or whose own timestamp is too old, is rejected.
 * - The customer is charged ceil(amount x rate x (1 + margin)) whole shillings. The caller stores the
 *   quote on the payment, so what was charged and at what rate can always be explained.
 *
 * Reactive and non-blocking: safe to call from the event loop.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.fx.enabled", havingValue = "true")
public class CurrencyConversionService {

    /** Thrown when no trustworthy rate is available or the currency is not offered. */
    public static class FxUnavailableException extends RuntimeException {
        public FxUnavailableException(String message) {
            super(message);
        }
    }

    private static final String KES = "KES";
    private static final String SOURCE = "exchangerate-api";
    private static final BigDecimal HUNDRED = BigDecimal.valueOf(100);
    private static final MathContext MC = new MathContext(16, RoundingMode.HALF_EVEN);
    private static final Duration JUMP_CHECK_WINDOW = Duration.ofDays(7);
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private record CachedRate(BigDecimal rate, Instant fetchedAt, Instant providerUpdatedAt) {}

    private final FxProperties props;
    private final WebClient webClient;
    private final Clock clock;

    private final ConcurrentMap<String, CachedRate> cache = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Mono<CachedRate>> inFlight = new ConcurrentHashMap<>();

    @PostConstruct
    void checkConfig() {
        if (props.getApiKey() == null || props.getApiKey().isBlank()) {
            log.warn("payments.fx.api-key is empty: using the open ExchangeRate-API endpoint "
                    + "(daily rates, throttled, attribution required). Use a keyed plan in production.");
        }
    }

    /** Fetch the supported currencies once at startup so the first customer does not wait for the provider. */
    @EventListener(ApplicationReadyEvent.class)
    void warmUp() {
        props.getSupportedCurrencies().forEach(code ->
                rateFor(normalise(code)).subscribe(
                        r -> log.info("FX ready: 1 {} = KES {}", code, r.rate().toPlainString()),
                        e -> log.warn("FX warm-up failed for {}: {}", code, describe(e))));
    }

    // ── Public API ───────────────────────────────────────────────────────────

    public boolean supports(String currency) {
        String code = normalise(currency);
        return KES.equals(code)
                || props.getSupportedCurrencies().stream().anyMatch(c -> c.equalsIgnoreCase(code));
    }

    /**
     * Prices {@code amount} of {@code currency} in whole KES. Completes with {@link FxUnavailableException}
     * when the currency is not offered or no trustworthy rate exists.
     */
    public Mono<KesQuote> quote(BigDecimal amount, String currency) {
        // defer: an invalid currency code surfaces as an error signal, not a thrown exception
        return Mono.defer(() -> priced(amount, currency));
    }

    private Mono<KesQuote> priced(BigDecimal amount, String currency) {
        if (amount == null || amount.signum() <= 0) {
            return Mono.error(new IllegalArgumentException("Amount must be positive"));
        }
        final String code = normalise(currency);
        final Instant now = clock.instant();
        final Instant validUntil = now.plus(props.getQuoteTtl());

        if (KES.equals(code)) {
            BigDecimal whole = amount.setScale(0, RoundingMode.CEILING);
            return Mono.just(new KesQuote(KES, amount, whole, BigDecimal.ONE, BigDecimal.ONE,
                    now, now, validUntil, "none"));
        }
        if (!supports(code)) {
            return Mono.error(new FxUnavailableException("Payments in " + code + " are not supported"));
        }

        return rateFor(code).map(cached -> toQuote(amount, code, cached, now, validUntil));
    }

    // ── Pricing ──────────────────────────────────────────────────────────────

    private KesQuote toQuote(BigDecimal amount, String code, CachedRate cached, Instant now, Instant validUntil) {
        BigDecimal factor = BigDecimal.ONE.add(props.getMarginPercent().divide(HUNDRED, MC));
        BigDecimal applied = cached.rate().multiply(factor, MC).setScale(6, RoundingMode.HALF_EVEN);
        BigDecimal kes = amount.multiply(applied, MC).setScale(0, RoundingMode.CEILING);
        if (kes.signum() <= 0) {
            kes = BigDecimal.ONE;
        }
        return new KesQuote(code, amount, kes,
                cached.rate().setScale(6, RoundingMode.HALF_EVEN), applied,
                cached.providerUpdatedAt(), now, validUntil, SOURCE);
    }

    // ── Rates: cache, single flight, stale fallback ──────────────────────────

    private Mono<CachedRate> rateFor(String code) {
        CachedRate cached = cache.get(code);
        if (cached != null && age(cached.fetchedAt()).compareTo(props.getCacheTtl()) < 0) {
            return Mono.just(cached);
        }
        return inFlight
                .computeIfAbsent(code, c -> fetch(c).doFinally(signal -> inFlight.remove(c)).cache())
                .onErrorResume(error -> staleOrFail(code, error));
    }

    private Mono<CachedRate> staleOrFail(String code, Throwable error) {
        CachedRate stale = cache.get(code);
        if (stale != null && age(stale.fetchedAt()).compareTo(props.getMaxStale()) <= 0) {
            log.warn("FX refresh failed for {}; using the rate fetched at {}: {}",
                    code, stale.fetchedAt(), describe(error));
            return Mono.just(stale);
        }
        log.error("FX rate for {} is unavailable: {}", code, describe(error));
        return Mono.error(new FxUnavailableException("Exchange rate for " + code + " is unavailable right now"));
    }

    private Mono<CachedRate> fetch(String code) {
        return webClient.get()
                .uri(ratesUrl(code))
                .retrieve()
                .bodyToMono(MAP_TYPE)
                .timeout(Duration.ofSeconds(8))
                .map(body -> parse(code, body))
                .doOnNext(rate -> {
                    cache.put(code, rate);
                    log.info("FX refreshed: 1 {} = KES {}", code, rate.rate().toPlainString());
                });
    }

    private String ratesUrl(String code) {
        String key = props.getApiKey();
        return (key == null || key.isBlank())
                ? props.getOpenUrl() + "/latest/" + code
                : props.getKeyedUrl() + "/" + key + "/latest/" + code;
    }

    private CachedRate parse(String code, Map<String, Object> body) {
        if (body == null || !"success".equals(String.valueOf(body.get("result")))) {
            throw new IllegalStateException("provider did not report success");
        }

        // Open endpoint calls the table "rates"; the keyed one calls it "conversion_rates".
        Object table = body.get("rates") != null ? body.get("rates") : body.get("conversion_rates");
        if (!(table instanceof Map<?, ?> rates) || rates.get(KES) == null) {
            throw new IllegalStateException("no KES rate in the response");
        }

        BigDecimal rate = new BigDecimal(String.valueOf(rates.get(KES)));
        if (rate.signum() <= 0) {
            throw new IllegalStateException("non-positive rate");
        }

        Instant now = clock.instant();
        Instant providerUpdated = body.get("time_last_update_unix") instanceof Number n
                ? Instant.ofEpochSecond(n.longValue())
                : now;
        if (Duration.between(providerUpdated, now).compareTo(props.getMaxProviderAge()) > 0) {
            throw new IllegalStateException("provider data is older than " + props.getMaxProviderAge());
        }

        CachedRate previous = cache.get(code);
        if (previous != null && age(previous.fetchedAt()).compareTo(JUMP_CHECK_WINDOW) < 0) {
            BigDecimal jump = rate.subtract(previous.rate()).abs()
                    .divide(previous.rate(), MC).multiply(HUNDRED, MC);
            if (jump.compareTo(props.getMaxJumpPercent()) > 0) {
                throw new IllegalStateException("rate moved " + jump.setScale(1, RoundingMode.HALF_UP)
                        + "% since the last fetch; rejected as suspicious");
            }
        }
        return new CachedRate(rate, now, providerUpdated);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private Duration age(Instant since) {
        return Duration.between(since, clock.instant());
    }

    private static String normalise(String currency) {
        String code = currency == null ? "" : currency.trim().toUpperCase();
        if (!code.matches("[A-Z]{3}")) {
            throw new FxUnavailableException("Invalid currency code");
        }
        return code;
    }

    /** Log text that never contains the API key (the key is part of the keyed URL). */
    private String describe(Throwable error) {
        if (error instanceof WebClientResponseException http) {
            return "HTTP " + http.getStatusCode().value();
        }
        String message = error.getClass().getSimpleName()
                + (error.getMessage() == null ? "" : ": " + error.getMessage());
        String key = props.getApiKey();
        return (key == null || key.isBlank()) ? message : message.replace(key, "***");
    }
}