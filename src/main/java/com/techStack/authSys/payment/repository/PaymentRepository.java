package com.techStack.authSys.payment.repository;

import com.techStack.authSys.payment.models.Payment;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * PaymentRepository
 *
 * Caller map:
 *   MpesaService.initiateStkPush()        → save()                     [inherited]
 *   PaymentService.handleMpesaCallback()  → findByCheckoutRequestId
 *   PaymentService.handleMpesaCallback()  → save()                     [inherited]
 *   PaymentService.getPaymentsByBooking() → findByBookingIdOrderByInitiatedAtDesc
 *   PaymentService.getSuccessPayment()    → findByBookingIdAndStatus
 *   PaymentService.getByCustomer()        → findByCustomerIdOrderByInitiatedAtDesc
 *   PaymentController.getById()           → findById()                  [inherited]
 *   PaymentService.getStats()             → countByStatus (×5), sumSuccessAmount
 */
@Repository
public interface PaymentRepository extends JpaRepository<Payment, UUID> {

    // ── Callback matching ─────────────────────────────────────────────────────

    /**
     * Look up a pending Payment by the Safaricom CheckoutRequestID.
     * This is the key used to match the async STK callback to the correct row.
     * Called immediately in PaymentService.handleMpesaCallback().
     */
    Optional<Payment> findByCheckoutRequestId(String checkoutRequestId);

    // ── Booking-scoped reads ──────────────────────────────────────────────────

    /**
     * All payments for a booking, newest first.
     * A booking may have multiple rows if first attempt failed and customer retried.
     */
    List<Payment> findByBookingIdOrderByInitiatedAtDesc(UUID bookingId);

    /**
     * The successful payment for a booking — for receipts and admin views.
     * Should return 0 or 1 results (only one SUCCESS per booking).
     */
    Optional<Payment> findByBookingIdAndStatus(UUID bookingId, PaymentStatus status);

    // ── Customer-scoped reads ─────────────────────────────────────────────────

    /**
     * All payments by a customer — payment history view.
     */
    List<Payment> findByCustomerIdOrderByInitiatedAtDesc(String customerId);

    // ── Admin stats ───────────────────────────────────────────────────────────

    /**
     * Count payments per status — dashboard stat card.
     * Called ×5 in getStats(), once per PaymentStatus value.
     */
    long countByStatus(PaymentStatus status);

    /**
     * Total KES collected from successful payments.
     * Used for revenue reporting on the admin dashboard.
     * Returns 0 if no successful payments exist.
     */

    @Query("select coalesce(sum(coalesce(p.chargeAmount, p.amount)), 0) from Payment p "
            + "where p.status = com.techStack.authSys.payment.models.PaymentStatus.SUCCESS")
    BigDecimal sumSuccessfulAmount();

    /**
     * Total revenue for a specific enquire-button.tsx — joins through Booking.
     * Used by admin enquire-button.tsx-level revenue reporting.
     */
    @Query("""
            SELECT COALESCE(SUM(p.amount), 0)
            FROM Payment p
            WHERE p.status     = com.techStack.authSys.payment.models.PaymentStatus.SUCCESS
              AND p.booking.tour.id = :tourId
            """)
    java.math.BigDecimal sumSuccessfulAmountByTour(@Param("tourId") UUID tourId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
    SELECT p
    FROM Payment p
    WHERE p.checkoutRequestId = :checkoutRequestId
    """)
    Optional<Payment> findByCheckoutRequestIdForUpdate(
            @Param("checkoutRequestId") String checkoutRequestId
    );

    /**
     * Existence check — does a SUCCESS payment already exist for this booking?
     * Guard in PaymentService to prevent double-confirming.
     */
    boolean existsByBookingIdAndStatus(UUID bookingId, PaymentStatus status);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select p from Payment p where p.id = :id")
    Optional<Payment> findByIdForUpdate(@Param("id") UUID id);

    List<Payment> findAllByBookingIdAndStatus(UUID bookingId, PaymentStatus status);

    boolean existsByMpesaReceiptNumberAndIdNot(String receipt, UUID id);

    /** Has this M-Pesa receipt already been recorded on any payment? */
    boolean existsByMpesaReceiptNumber(String mpesaReceiptNumber);

    List<Payment> findTop50ByStatusAndInitiatedAtBeforeOrderByInitiatedAtAsc(
            PaymentStatus status, OffsetDateTime cutoff);

    /** Attempts started since a point in time; used to rate-limit prompts per booking. */
    long countByBookingIdAndInitiatedAtAfter(UUID bookingId, OffsetDateTime since);
    long countByQuoteIdAndInitiatedAtAfter(UUID quoteId, OffsetDateTime since);

    boolean existsByQuoteIdAndStatus(UUID quoteId, PaymentStatus status);
}