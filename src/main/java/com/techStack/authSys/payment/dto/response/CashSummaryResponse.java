package com.techStack.authSys.payment.dto.response;

import java.math.BigDecimal;
import java.util.List;

/**
 * Money actually received, never mixed across currencies.
 * Every list holds one entry per currency.
 */
public record CashSummaryResponse(
        CashPeriod today,
        CashPeriod thisWeek,
        CashPeriod thisMonth,
        CashPeriod lastMonth,
        long awaitingVerification,
        long awaitingPaymentEnquiries,
        List<CurrencyAmount> outstandingBalances
) {
    public record CurrencyAmount(String currency, BigDecimal amount, long count) {}

    public record CashPeriod(List<CurrencyAmount> collected) {}
}