package com.techStack.authSys.payment.dto.request;

import jakarta.validation.constraints.*;

import java.math.BigDecimal;
import java.util.UUID;

/**
 * POST /api/payments/mpesa/stk-push
 * Send exactly one of bookingId (balance) or quoteId (before a booking exists).
 * PaymentService re-validates the amount against the locked record.
 */
public record StkPushRequest(

        UUID bookingId,
        UUID quoteId,

        @NotNull(message = "Payment amount is required")
        @Positive(message = "Payment amount must be greater than zero")
        @DecimalMin(value = "0.01", message = "Payment amount must be greater than zero")
        @Digits(integer = 10, fraction = 2, message = "Use at most two decimal places")
        BigDecimal amount,

/** KES the customer was shown. If the real charge is more than 1% higher, the request is refused. */
        @Positive
        BigDecimal expectedKes,   // optional

        /** Safaricom numbers: 2547XXXXXXXX or 2541XXXXXXXX. */
        @NotBlank(message = "Phone number is required")
        @Pattern(regexp = "^254[17]\\d{8}$", message = "Phone number must be in format 2547XXXXXXXX")
        String phoneNumber,

        /** Shown on the prompt; max 12 chars. Defaults to "Tour Booking". */
        @Size(max = 12)
        String description
) {
        @AssertTrue(message = "Send either a booking ID or a quote ID")
        public boolean isExactlyOneTarget() {
                return (bookingId == null) != (quoteId == null);
        }
}