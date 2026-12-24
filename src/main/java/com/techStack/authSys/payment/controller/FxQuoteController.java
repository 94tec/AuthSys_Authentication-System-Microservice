package com.techStack.authSys.payment.controller;

import com.techStack.authSys.common.exception.CustomException;
import com.techStack.authSys.payment.fx.CurrencyConversionService;
import com.techStack.authSys.payment.fx.CurrencyConversionService.FxUnavailableException;
import com.techStack.authSys.payment.fx.KesQuote;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;

/**
 * GET /api/payments/mpesa/fx-quote?amount=450&currency=USD
 *
 * Read-only price preview for the payment screen. It touches no booking and no money: the real
 * charge is priced again on the server when the prompt is sent (see PaymentService).
 * Needs a rule in SecurityConfig: GET /api/payments/mpesa/fx-quote -> signed-in users.
 */
@RestController
@RequestMapping("/api/payments/mpesa")
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.fx.enabled", havingValue = "true")
@Tag(name = "M-Pesa FX", description = "KES price preview for foreign-currency bookings")
public class FxQuoteController {

    private static final BigDecimal MAX_AMOUNT = new BigDecimal("1000000");

    private final CurrencyConversionService fx;

    @GetMapping("/fx-quote")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "How much KES an amount in another currency costs right now")
    public Mono<KesQuote> quote(@RequestParam BigDecimal amount, @RequestParam String currency) {
        if (amount.signum() <= 0 || amount.compareTo(MAX_AMOUNT) > 0 || amount.scale() > 2) {
            return Mono.error(new CustomException(HttpStatus.BAD_REQUEST,
                    "Enter an amount above zero with at most two decimal places."));
        }

        return fx.quote(amount, currency)
                .onErrorMap(FxUnavailableException.class,
                        e -> new CustomException(HttpStatus.SERVICE_UNAVAILABLE, e.getMessage()));
    }
}