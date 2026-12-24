
package com.techStack.authSys.payment.models;

import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.common.models.BaseEntity;
import com.techStack.authSys.tour.models.EnquiryQuote;
import jakarta.persistence.*;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.OffsetDateTime;

@Entity
@Table(
        name = "payments",
        indexes = {
                @Index(name = "idx_payment_booking", columnList = "booking_id"),
                @Index(name = "idx_payment_quote", columnList = "quote_id"),
                @Index(name = "idx_payment_status", columnList = "status"),
                @Index(name = "idx_payment_checkout_request", columnList = "checkout_request_id"),
                @Index(name = "idx_payment_mpesa_receipt", columnList = "mpesa_receipt_number"),
                @Index(name = "idx_payment_customer", columnList = "customer_id")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Payment extends BaseEntity {

    // ── Payment target ──────────────────────────────────────────────────────

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "booking_id", updatable = false)
    private Booking booking;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "quote_id", updatable = false)
    private EnquiryQuote quote;

    @NotBlank
    @Column(name = "customer_id", nullable = false, length = 128, updatable = false)
    private String customerId;

    /**
     * Original amount credited to the booking or quote.
     * This is NOT necessarily the amount charged by M-Pesa.
     */
    @NotNull
    @DecimalMin("1.00")
    @Column(name = "amount", nullable = false, precision = 12, scale = 2, updatable = false)
    private BigDecimal amount;

    /**
     * Original booking/quote currency, e.g. KES, USD, EUR or GBP.
     */
    @NotBlank
    @Column(name = "currency", nullable = false, length = 3, updatable = false)
    @Builder.Default
    private String currency = "KES";

    // ── M-Pesa charge and FX snapshot ────────────────────────────────────────

    /**
     * Actual amount requested from Daraja.
     * M-Pesa charges must be whole KES.
     */
    @NotNull
    @DecimalMin("1")
    @Column(name = "charge_amount", nullable = false, precision = 12, scale = 0, updatable = false)
    private BigDecimal chargeAmount;

    @NotBlank
    @Column(name = "charge_currency", nullable = false, length = 3, updatable = false)
    @Builder.Default
    private String chargeCurrency = "KES";

    /** Market exchange rate before applying the FX margin. */
    @Column(name = "fx_market_rate", precision = 18, scale = 8, updatable = false)
    private BigDecimal marketRate;

    /** Actual rate used to calculate the KES charge, including the margin. */
    @Column(name = "fx_applied_rate", precision = 18, scale = 8, updatable = false)
    private BigDecimal appliedRate;

    /** Timestamp of the underlying market rate. */
    @Column(name = "fx_rate_as_of", updatable = false)
    private Instant fxRateAsOf;

    /** Timestamp when the conversion quote was created. */
    @Column(name = "fx_quoted_at", updatable = false)
    private Instant fxQuotedAt;

    /** Expiry of the conversion quote used for this payment. */
    @Column(name = "fx_valid_until", updatable = false)
    private Instant fxValidUntil;

    /** FX provider/source used to obtain the market rate. */
    @Column(name = "fx_source", length = 100, updatable = false)
    private String fxSource;

    // ── Payment method and status ────────────────────────────────────────────

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "method", nullable = false, length = 20, updatable = false)
    private PaymentMethod method;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    @Builder.Default
    private PaymentStatus status = PaymentStatus.PENDING;

    // ── Daraja fields ────────────────────────────────────────────────────────

    @Column(name = "phone_number", length = 20)
    private String phoneNumber;

    @Column(name = "checkout_request_id", length = 100)
    private String checkoutRequestId;

    @Column(name = "merchant_request_id", length = 100)
    private String merchantRequestId;

    @Column(name = "mpesa_receipt_number", length = 50)
    private String mpesaReceiptNumber;

    @Column(name = "result_code")
    private Integer resultCode;

    @Column(name = "result_description", length = 300)
    private String resultDescription;

    @Column(name = "raw_callback_payload", columnDefinition = "TEXT")
    private String rawCallbackPayload;

    // ── Review / reconciliation ─────────────────────────────────────────────

    @Column(name = "review_reason", length = 300)
    private String reviewReason;

    @Column(name = "last_reconciled_at")
    private OffsetDateTime lastReconciledAt;

    @Column(name = "reconcile_attempts", nullable = false)
    @Builder.Default
    private int reconcileAttempts = 0;

    // ── Timestamps ───────────────────────────────────────────────────────────

    @Column(name = "initiated_at", updatable = false)
    @Builder.Default
    private OffsetDateTime initiatedAt = OffsetDateTime.now();

    @Column(name = "completed_at")
    private OffsetDateTime completedAt;

    // ── Guarded transitions ──────────────────────────────────────────────────

    public void markSuccess(String receipt, String evidence) {
        if (status == PaymentStatus.SUCCESS) return;
        requirePending("complete");

        this.status = PaymentStatus.SUCCESS;
        this.mpesaReceiptNumber = receipt;
        this.rawCallbackPayload = evidence;
        this.resultCode = 0;
        this.resultDescription = "Payment successful";
        this.completedAt = OffsetDateTime.now();
    }

    public void markFailed(int code, String description, String evidence) {
        requirePending("fail");

        this.status = PaymentStatus.FAILED;
        this.resultCode = code;
        this.resultDescription = truncate(description, 300);
        this.rawCallbackPayload = evidence;
        this.completedAt = OffsetDateTime.now();
    }

    public void markCancelled(String evidence) {
        requirePending("cancel");

        this.status = PaymentStatus.CANCELLED;
        this.resultCode = 1032;
        this.resultDescription = "Request cancelled by user";
        this.rawCallbackPayload = evidence;
        this.completedAt = OffsetDateTime.now();
    }

    public void markExpired(String description, String evidence) {
        requirePending("expire");

        this.status = PaymentStatus.EXPIRED;
        this.resultCode = 1037;
        this.resultDescription = truncate(description, 300);
        this.rawCallbackPayload = evidence;
        this.completedAt = OffsetDateTime.now();
    }

    public void flagForReview(String reason) {
        if (status == PaymentStatus.REQUIRES_REVIEW) return;

        if (status == PaymentStatus.SUCCESS || status == PaymentStatus.REFUNDED) {
            throw new IllegalStateException(
                    "Cannot flag a " + status + " payment for review"
            );
        }

        this.status = PaymentStatus.REQUIRES_REVIEW;
        this.reviewReason = truncate(reason, 300);
        this.completedAt = OffsetDateTime.now();
    }

    public void markRefunded() {
        if (status != PaymentStatus.SUCCESS) {
            throw new IllegalStateException(
                    "Only a SUCCESS payment can be refunded. Current: " + status
            );
        }

        this.status = PaymentStatus.REFUNDED;
        this.completedAt = OffsetDateTime.now();
    }

    // ── Validation ───────────────────────────────────────────────────────────

    private void requirePending(String action) {
        if (status != PaymentStatus.PENDING) {
            throw new IllegalStateException(
                    "Cannot " + action + " a payment in status " + status
            );
        }
    }

    private static String truncate(String value, int max) {
        return value == null || value.length() <= max
                ? value
                : value.substring(0, max);
    }

    @PrePersist
    @PreUpdate
    private void validatePayment() {
        boolean hasBooking = booking != null;
        boolean hasQuote = quote != null;

        if (hasBooking == hasQuote) {
            throw new IllegalStateException(
                    "A payment must be linked to exactly one booking or quote."
            );
        }

        if (amount == null || amount.signum() <= 0) {
            throw new IllegalStateException("Original payment amount must be positive.");
        }

        if (currency == null || currency.isBlank()) {
            throw new IllegalStateException("Original payment currency is required.");
        }

        if (chargeAmount == null || chargeAmount.signum() <= 0) {
            throw new IllegalStateException("M-Pesa charge amount must be positive.");
        }

        if (chargeAmount.stripTrailingZeros().scale() > 0) {
            throw new IllegalStateException("M-Pesa charge amount must be a whole KES amount.");
        }

        if (!"KES".equalsIgnoreCase(chargeCurrency)) {
            throw new IllegalStateException("M-Pesa charge currency must be KES.");
        }

        boolean hasFx = !"KES".equalsIgnoreCase(currency);

        if (hasFx) {
            if (marketRate == null || marketRate.signum() <= 0
                    || appliedRate == null || appliedRate.signum() <= 0
                    || fxQuotedAt == null || fxValidUntil == null
                    || fxSource == null || fxSource.isBlank()) {
                throw new IllegalStateException(
                        "Foreign-currency payments require a complete FX quote snapshot."
                );
            }

            if (!fxValidUntil.isAfter(fxQuotedAt)) {
                throw new IllegalStateException("FX quote expiry must be after its quoted time.");
            }
        }
    }
}
