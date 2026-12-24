package com.techStack.authSys.payment.fx;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.List;

/**
 * Settings for converting foreign-currency bookings to KES before an M-Pesa prompt.
 * Off unless payments.fx.enabled=true. When on, bad values stop the app at startup.
 */
@Getter
@Setter
@Validated
@Component
@ConfigurationProperties(prefix = "payments.fx")
@ConditionalOnProperty(name = "payments.fx.enabled", havingValue = "true")
public class FxProperties {

    private boolean enabled;

    /** ExchangeRate-API open endpoint: no key, daily rates, attribution required, throttled. */
    @NotBlank
    @Pattern(regexp = "https://\\S+")
    private String openUrl = "https://open.er-api.com/v6";

    /** ExchangeRate-API keyed endpoint, used when apiKey is set. */
    @NotBlank
    @Pattern(regexp = "https://\\S+")
    private String keyedUrl = "https://v6.exchangerate-api.com/v6";

    /** Leave empty to use the open endpoint. Set it in the environment, never in git. */
    private String apiKey = "";

    /**
     * Added on top of the market rate, in percent. Covers the rate moving before the money settles
     * and conversion costs. The customer sees the final rate, so keep it modest.
     */
    @NotNull
    @DecimalMin("0")
    @DecimalMax("10")
    private BigDecimal marginPercent = new BigDecimal("2.0");

    /** How long a fetched rate is reused before asking the provider again. */
    @NotNull
    private Duration cacheTtl = Duration.ofHours(1);

    /** If the provider is down, the last good rate is still used this long. After that conversion stops. */
    @NotNull
    private Duration maxStale = Duration.ofHours(24);

    /** A provider response whose own timestamp is older than this is rejected. */
    @NotNull
    private Duration maxProviderAge = Duration.ofHours(36);

    /** A new rate that differs from the previous one by more than this percent is rejected as suspicious. */
    @NotNull
    @DecimalMin("1")
    @DecimalMax("100")
    private BigDecimal maxJumpPercent = new BigDecimal("25");

    /** How long a shown quote is meant to be good for. The server still re-prices when the prompt is sent. */
    @NotNull
    private Duration quoteTtl = Duration.ofMinutes(10);

    @NotEmpty
    private List<@Pattern(regexp = "[A-Za-z]{3}", message = "must be a 3-letter currency code") String>
            supportedCurrencies = List.of("USD", "EUR", "GBP");
}