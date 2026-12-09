package com.techStack.authSys.payment.dto.request;

import jakarta.validation.constraints.NotBlank;

public record RejectPaymentRequest(
        @NotBlank String reason
) {}