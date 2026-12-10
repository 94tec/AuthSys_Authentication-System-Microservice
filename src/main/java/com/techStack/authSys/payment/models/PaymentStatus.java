package com.techStack.authSys.payment.models;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Lifecycle of ONE M-Pesa payment attempt (the booking's overall money state is
 * booking.models.PaymentStatus; the two are deliberately separate).
 *
 *   PENDING  -> SUCCESS          Daraja confirms the charge succeeded (verified by STK Query)
 *            -> FAILED           charge did not succeed
 *            -> CANCELLED        customer dismissed the prompt (1032)
 *            -> EXPIRED          prompt timed out (1037)
 *            -> REQUIRES_REVIEW  money may have moved but automatic settlement is unsafe
 *   FAILED | CANCELLED | EXPIRED -> REQUIRES_REVIEW   (late success after the attempt was closed)
 *   SUCCESS  -> REFUNDED         recorded only after the refund was really paid out
 */
@Getter
@RequiredArgsConstructor
public enum PaymentStatus {

    PENDING("STK push sent, awaiting customer confirmation"),
    SUCCESS("Payment received and verified"),
    FAILED("Payment failed"),
    CANCELLED("Customer cancelled the payment prompt"),
    EXPIRED("The payment prompt timed out"),
    REQUIRES_REVIEW("Staff must check this payment manually"),
    REFUNDED("Payment refunded to customer");

    private final String description;
}