package com.techStack.authSys.payment.dto.request;

import com.google.firebase.database.annotations.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;

import java.math.BigDecimal;

public record VerifyPaymentRequest(
        @NotNull @Positive BigDecimal receivedAmount,   // what the statement shows
        @Size(max = 500) String note) {}
