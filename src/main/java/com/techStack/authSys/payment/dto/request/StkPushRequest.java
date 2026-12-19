package com.techStack.authSys.payment.dto.request;

import jakarta.validation.constraints.*;

import java.math.BigDecimal;
import java.util.UUID;

/**
 * POST /api/payments/mpesa/stk-push
 * The customer chooses the amount; PaymentService re-validates it against the LOCKED booking balance.
 */
public record StkPushRequest(

        @NotNull(message = "Booking ID is required")
        UUID bookingId,
        UUID quoteId,

        @NotNull(message = "Payment amount is required")
        @Positive(message = "Payment amount must be greater than zero")
        @DecimalMin(value = "1", message = "Minimum payment is KES 1")
        @Digits(integer = 10, fraction = 0, message = "M-Pesa payments must be whole Kenyan shillings")
        BigDecimal amount,

        /** Safaricom numbers: 2547XXXXXXXX or 2541XXXXXXXX. */
        @NotBlank(message = "Phone number is required")
        @Pattern(regexp = "^254[17]\\d{8}$", message = "Phone number must be in format 2547XXXXXXXX")
        String phoneNumber,

        /** Shown on the prompt; max 12 chars (MpesaService truncates). Defaults to "Tour Booking". */
        @Size(max = 12)
        String description
) {}