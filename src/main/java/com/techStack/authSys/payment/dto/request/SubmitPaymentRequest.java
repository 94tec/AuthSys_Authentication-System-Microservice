package com.techStack.authSys.payment.dto.request;

import com.techStack.authSys.payment.models.PaymentChannel;
import jakarta.validation.constraints.*;
import java.math.BigDecimal;
import java.time.OffsetDateTime;

public record SubmitPaymentRequest(
        @NotNull PaymentChannel channel,
        @NotBlank @Size(min = 6, max = 40)
        @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9\\-/_]*$") String referenceCode,
        @NotNull @Positive @Digits(integer = 10, fraction = 2) BigDecimal amountPaid,
        @NotNull @PastOrPresent OffsetDateTime paymentDateTime,
        @Size(max = 150) String payerName
) {}