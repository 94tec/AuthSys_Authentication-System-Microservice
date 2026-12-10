package com.techStack.authSys.auth.filter;

import com.techStack.authSys.config.security.RateLimitProperties;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Rate Limiting Filter (registered as a bean in SecurityConfig).
 *
 * Applies a global limit and per-IP limits before authentication runs. Authentication itself is
 * done solely by FirebaseSecurityContextRepository; this filter only gates on rate limits.
 *
 * Two tiers per IP, each with its own bucket:
 *   "auth": login, registration, OTP, email verification, first-time setup, password reset,
 *           super-admin bootstrap. These are the brute-force targets, so they are limited
 *           (previously they were exempt, which left them unprotected).
 *   "api" : everything else.
 *
 * Exempt (never limited): docs, health, static assets, and the Safaricom callback, whose traffic
 * comes from a few shared IPs and is protected by a URL secret and an IP allowlist instead.
 */
@Slf4j
@RequiredArgsConstructor
public class FirebaseAuthFilter implements WebFilter {

    /* =========================
       Constants
       ========================= */

    /** Exact paths, or prefixes when they end with "/". Not rate limited at all. */
    private static final Set<String> UNLIMITED_PATHS = Set.of(
            "/swagger-ui.html", "/swagger-ui/", "/v3/api-docs/", "/webjars/",
            "/actuator/health", "/actuator/health/", "/health/", "/favicon.ico",
            "/static/", "/css/", "/js/", "/images/",
            "/api/payments/mpesa/callback/"
    );

    /** Brute-force targets: limited with the stricter "ipSensitive" budget. */
    private static final Set<String> SENSITIVE_PATHS = Set.of(
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/verify-email",
            "/api/auth/resend-verification",
            "/api/auth/check-email",
            "/api/auth/first-time-setup/",
            "/api/auth/login-otp/",
            "/api/otp/",
            "/api/password-reset/",
            "/api/super-admin/"
    );

    /* =========================
       Dependencies
       ========================= */

    private final RateLimitProperties rateLimitProperties;
    private final MeterRegistry meterRegistry;
    private final Clock clock;

    /**
     * How many proxies in front of the app append to X-Forwarded-For (default 1, e.g. just the host's
     * load balancer). The client IP is the entry that many places from the RIGHT, because everything
     * to the left can be forged by the caller. Use 2 if a CDN sits in front of the load balancer.
     * Check with a real request (log the header once) before relying on it.
     */
    @Value("${app.security.trusted-proxy-hops:1}")
    private int trustedProxyHops = 1;

    /* =========================
       Rate Limiting State
       ========================= */

    private Bucket globalRateLimiter;
    private final Map<String, Bucket> ipRateLimiters = new ConcurrentHashMap<>();
    private final Map<String, Instant> ipLastAccessMap = new ConcurrentHashMap<>();
    private final ScheduledExecutorService cleanupExecutor = Executors.newSingleThreadScheduledExecutor();

    /* =========================
       Initialization
       ========================= */

    @PostConstruct
    public void init() {
        this.globalRateLimiter = Bucket.builder()
                .addLimit(Bandwidth.classic(
                        rateLimitProperties.getGlobal(),
                        Refill.intervally(
                                rateLimitProperties.getGlobal(),
                                Duration.ofMinutes(rateLimitProperties.getWindowMinutes())
                        )
                ))
                .build();

        cleanupExecutor.scheduleAtFixedRate(this::cleanupOldRateLimiters, 1, 1, TimeUnit.HOURS);
        meterRegistry.gauge("auth.rate_limit.ips", ipRateLimiters, Map::size);

        log.info("FirebaseAuthFilter (rate-limit only) initialized at {} (trusted proxy hops: {})",
                clock.instant(), trustedProxyHops);
    }

    @PreDestroy
    public void shutdown() {
        cleanupExecutor.shutdown();
        log.info("FirebaseAuthFilter shutdown at {}", clock.instant());
    }

    /* =========================
       Filter
       ========================= */

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().value();

        if (matches(UNLIMITED_PATHS, path)) {
            return chain.filter(exchange);
        }

        boolean sensitive = matches(SENSITIVE_PATHS, path);
        String clientIp = getClientIp(request);
        Instant now = clock.instant();

        if (!globalRateLimiter.tryConsume(1)) {
            meterRegistry.counter("auth.rate_limit.global_hits").increment();
            log.warn("Global rate limit exceeded (IP {}) at {}", clientIp, now);
            return respondWithTooManyRequests(exchange);
        }

        // One bucket per IP per tier, so a burst of normal API calls cannot consume the login budget
        // (and the tier is decided by THIS request's path, not by whichever path came first).
        String key = clientIp + (sensitive ? "|auth" : "|api");
        Bucket ipBucket = getOrCreateIpBucket(key, sensitive, now);

        if (!ipBucket.tryConsume(1)) {
            // Tag by tier, never by IP: an IP tag would create one metric series per client.
            meterRegistry.counter("auth.rate_limit.ip_hits", "tier", sensitive ? "auth" : "api").increment();
            log.warn("Rate limit exceeded: IP {} tier {} path {}", clientIp, sensitive ? "auth" : "api", path);
            return respondWithTooManyRequests(exchange);
        }

        // Authentication happens downstream, solely via FirebaseSecurityContextRepository.
        return chain.filter(exchange);
    }

    /* =========================
       Rate Limiting Methods
       ========================= */

    private Bucket createIpRateLimiter(boolean sensitive) {
        int limit = sensitive
                ? rateLimitProperties.getIpSensitive()
                : rateLimitProperties.getIpStandard();

        return Bucket.builder()
                .addLimit(Bandwidth.classic(
                        limit,
                        Refill.intervally(limit, Duration.ofMinutes(rateLimitProperties.getWindowMinutes()))
                ))
                .build();
    }

    private Bucket getOrCreateIpBucket(String key, boolean sensitive, Instant now) {
        ipLastAccessMap.put(key, now);
        return ipRateLimiters.computeIfAbsent(key, k -> createIpRateLimiter(sensitive));
    }

    private void cleanupOldRateLimiters() {
        Instant threshold = clock.instant().minus(Duration.ofHours(24));

        ipLastAccessMap.entrySet().removeIf(entry -> {
            boolean stale = entry.getValue().isBefore(threshold);
            if (stale) {
                ipRateLimiters.remove(entry.getKey());
            }
            return stale;
        });

        log.info("Rate limiter cleanup completed. Active buckets: {}", ipRateLimiters.size());
    }

    /* =========================
       Response
       ========================= */

    private Mono<Void> respondWithTooManyRequests(ServerWebExchange exchange) {
        if (exchange.getResponse().isCommitted()) {
            log.warn("Response already committed, skipping 429 write");
            return Mono.empty();
        }

        exchange.getResponse().getHeaders().set(
                "Retry-After", String.valueOf(rateLimitProperties.getWindowMinutes() * 60));

        if (!exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS)) {
            log.warn("Could not set 429 status, response likely already committed");
            return Mono.empty();
        }
        return exchange.getResponse().setComplete();
    }

    /* =========================
       Utilities
       ========================= */

    /** Takes the X-Forwarded-For entry our own proxy appended; anything further left is caller-controlled. */
    private String getClientIp(ServerHttpRequest request) {
        String xff = request.getHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            String[] hops = xff.split(",");
            int index = Math.max(0, hops.length - Math.max(1, trustedProxyHops));
            String candidate = hops[index].trim();
            if (!candidate.isEmpty()) {
                return candidate;
            }
        }

        if (request.getRemoteAddress() != null) {
            return request.getRemoteAddress().getAddress().getHostAddress();
        }
        return "unknown";
    }

    /** True if path equals an entry, or starts with an entry that ends in "/". */
    private static boolean matches(Set<String> patterns, String path) {
        for (String pattern : patterns) {
            if (path.equals(pattern) || (pattern.endsWith("/") && path.startsWith(pattern))) {
                return true;
            }
        }
        return false;
    }
}