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
import java.time.OffsetDateTime;

/**
 * One M-Pesa payment attempt for a booking. A booking may have several rows
 * (retries, deposit then balance), and several may be SUCCESS.
 *
 * State changes go through the guarded domain methods below; they refuse
 * illegal transitions and are safe to call twice for the same outcome.
 * Settlement is done by MpesaSettlementService, never directly from a callback.
 */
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

    /**
     * Booking payment target.
     * Null when the payment is made against an accepted quote.
     */
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "booking_id", updatable = false)
    private Booking booking;

    /**
     * Quote payment target.
     * Null when the payment is made against an existing booking.
     */
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "quote_id", updatable = false)
    private EnquiryQuote quote;

    /** Denormalised Firebase UID of the paying customer. */
    @NotBlank
    @Column(name = "customer_id", nullable = false, length = 128, updatable = false)
    private String customerId;

    @NotNull
    @DecimalMin("1.00")
    @Column(name = "amount", nullable = false, precision = 12, scale = 2, updatable = false)
    private BigDecimal amount;

    @Column(name = "currency", length = 3, nullable = false, updatable = false)
    @Builder.Default
    private String currency = "KES";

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

    /** Number the STK push was sent to, format 2547XXXXXXXX. */
    @Column(name = "phone_number", length = 20)
    private String phoneNumber;

    /** Safaricom CheckoutRequestID: the key for callbacks and STK Query. Unique when present. */
    @Column(name = "checkout_request_id", length = 100)
    private String checkoutRequestId;

    @Column(name = "merchant_request_id", length = 100)
    private String merchantRequestId;

    /** M-Pesa receipt (e.g. QHT7AN6BA2). Unique when present. Null if settled via reconciliation. */
    @Column(name = "mpesa_receipt_number", length = 50)
    private String mpesaReceiptNumber;

    @Column(name = "result_code")
    private Integer resultCode;

    @Column(name = "result_description", length = 300)
    private String resultDescription;

    /** Evidence behind the final state: the callback JSON or the Daraja STK Query response. */
    @Column(name = "raw_callback_payload", columnDefinition = "TEXT")
    private String rawCallbackPayload;

    // ── Review / reconciliation ──────────────────────────────────────────────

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

    /** receipt may be null when Daraja confirmed success via STK Query but no callback arrived. */
    public void markSuccess(String receipt, String evidence) {
        if (status == PaymentStatus.SUCCESS) return; // idempotent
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

    /** ResultCode 1032: request cancelled by user. */
    public void markCancelled(String evidence) {
        requirePending("cancel");
        this.status = PaymentStatus.CANCELLED;
        this.resultCode = 1032;
        this.resultDescription = "Request cancelled by user";
        this.rawCallbackPayload = evidence;
        this.completedAt = OffsetDateTime.now();
    }

    /** ResultCode 1037: the prompt timed out. */
    public void markExpired(String description, String evidence) {
        requirePending("expire");
        this.status = PaymentStatus.EXPIRED;
        this.resultCode = 1037;
        this.resultDescription = truncate(description, 300);
        this.rawCallbackPayload = evidence;
        this.completedAt = OffsetDateTime.now();
    }

    /** Money may have moved but automatic settlement is unsafe: a person must look. First reason wins. */
    public void flagForReview(String reason) {
        if (status == PaymentStatus.REQUIRES_REVIEW) return;
        if (status == PaymentStatus.SUCCESS || status == PaymentStatus.REFUNDED) {
            throw new IllegalStateException("Cannot flag a " + status + " payment for review");
        }
        this.status = PaymentStatus.REQUIRES_REVIEW;
        this.reviewReason = truncate(reason, 300);
        this.completedAt = OffsetDateTime.now();
    }

    /** Only after the money has really been returned (this class does not move money). */
    public void markRefunded() {
        if (status != PaymentStatus.SUCCESS) {
            throw new IllegalStateException("Only a SUCCESS payment can be refunded. Current: " + status);
        }
        this.status = PaymentStatus.REFUNDED;
        this.completedAt = OffsetDateTime.now();
    }

    private void requirePending(String action) {
        if (status != PaymentStatus.PENDING) {
            throw new IllegalStateException("Cannot " + action + " a payment in status " + status);
        }
    }

    private static String truncate(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
    @PrePersist
    @PreUpdate
    private void validatePaymentTarget() {
        boolean hasBooking = booking != null;
        boolean hasQuote = quote != null;

        if (hasBooking == hasQuote) {
            throw new IllegalStateException(
                    "A payment must be linked to exactly one booking or quote."
            );
        }
    }
}