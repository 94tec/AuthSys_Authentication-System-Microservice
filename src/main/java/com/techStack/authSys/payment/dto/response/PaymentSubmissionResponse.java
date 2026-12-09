package com.techStack.authSys.payment.dto.response;

import com.techStack.authSys.payment.models.PaymentChannel;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

/**
 * One shape for admins and customers. For customers the service nulls the
 * internal fields (verifiedBy, verificationNote); see PaymentSubmissionService.toResponse.
 */
public record PaymentSubmissionResponse(
        UUID id,
        UUID quoteId,
        UUID enquiryId,
        UUID tourId,
        String customerName,
        String tourName,
        PaymentChannel channel,
        String referenceCode,
        BigDecimal amountPaid,          // what the customer claimed
        BigDecimal verifiedAmount,      // what staff confirmed on the statement (null until verified)
        BigDecimal quoteTotal,
        String currency,
        Integer adultCount,
        Integer childCount,
        String payerName,
        PaymentSubmissionStatus status,
        String verifiedBy,              // admin-only
        Instant verifiedAt,
        String rejectionReason,         // customer-visible: staff must write it for the customer
        String verificationNote,        // admin-only
        String bookingReference,
        Instant createdDate,
        boolean isBalancePayment
) {}