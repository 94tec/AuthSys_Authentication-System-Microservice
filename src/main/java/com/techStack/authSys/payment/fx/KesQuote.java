package com.techStack.authSys.payment.fx;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * What a foreign-currency amount costs in KES, as of one moment.
 *
 * @param fromCurrency  ISO code of the booking currency (KES for a plain KES booking)
 * @param fromAmount    amount in the booking currency that will be credited to the booking
 * @param kesAmount     whole shillings, rounded up: exactly what the M-Pesa prompt charges
 * @param marketRate    1 fromCurrency = marketRate KES, as published by the provider
 * @param appliedRate   marketRate including the configured margin; kesAmount = fromAmount x appliedRate, rounded up
 * @param rateAsOf      when the provider says the rate was published
 * @param quotedAt      when this quote was computed
 * @param validUntil    how long the quote is meant to be shown for
 * @param source        where the rate came from
 */
public record KesQuote(
        String fromCurrency,
        BigDecimal fromAmount,
        BigDecimal kesAmount,
        BigDecimal marketRate,
        BigDecimal appliedRate,
        Instant rateAsOf,
        Instant quotedAt,
        Instant validUntil,
        String source) {
}