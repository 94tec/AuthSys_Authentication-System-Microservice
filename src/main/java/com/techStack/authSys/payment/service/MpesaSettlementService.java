package com.techStack.authSys.payment.service;

import com.techStack.authSys.payment.repository.PaymentSubmissionRepository;
import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.booking.models.BookingStatus;
import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.payment.models.Payment;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.models.PaymentChannel;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.QuoteStatus;
import com.techStack.authSys.tour.models.TourEnquiry;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.UUID;
import java.time.Instant;
import java.util.Locale;

/**
 * The ONLY place an M-Pesa attempt changes state. Blocking JPA, short transactions, no HTTP calls inside.
 *
 * Lock order is always payment first, then booking. Every method is safe to repeat: a payment that is
 * already final is left alone, so duplicate callbacks and overlapping reconciliation runs can never apply
 * the same money twice. Anything unsafe to settle automatically becomes REQUIRES_REVIEW with a reason.
 *
 * Call from Schedulers.boundedElastic() (or a scheduler thread), never from the event loop.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaSettlementService {

    public enum Outcome { SETTLED, FAILED, CANCELLED, EXPIRED, REVIEW, ALREADY_FINAL, STILL_PENDING }

    private final PaymentRepository paymentRepository;
    private final BookingRepository bookingRepository;
    private final PaymentSubmissionRepository submissionRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final TransactionTemplate transactionTemplate;

    // ── Success ──────────────────────────────────────────────────────────────

    /**
     * Daraja has confirmed (via STK Query) that the charge succeeded.
     * receipt / callbackAmount / callbackPhone come from an UNTRUSTED callback and are optional
     * cross-checks. The amount applied is always OUR recorded amount.
     */
    public Outcome applySuccess(UUID paymentId, String receipt, BigDecimal callbackAmount,
                                String callbackPhone, String evidence) {
        final String cleanReceipt = cleanReceipt(receipt);

        return transactionTemplate.execute(tx -> {
            Payment p = lock(paymentId);

            if (p.getStatus() == PaymentStatus.SUCCESS || p.getStatus() == PaymentStatus.REFUNDED) {
                return Outcome.ALREADY_FINAL;
            }
            if (p.getStatus() == PaymentStatus.REQUIRES_REVIEW) {
                return Outcome.REVIEW;
            }
            if (p.getStatus() != PaymentStatus.PENDING) {
                // FAILED / CANCELLED / EXPIRED, yet Safaricom says the money moved.
                return review(p, "Safaricom confirms the charge succeeded after this attempt was marked "
                        + p.getStatus() + (cleanReceipt != null ? " (receipt " + cleanReceipt + ")" : ""), evidence);
            }

            if (callbackAmount != null && callbackAmount.compareTo(p.getAmount()) != 0) {
                return review(p, "Callback amount " + callbackAmount + " differs from the amount requested "
                        + p.getAmount(), evidence);
            }
            // Only compare a full number; masked values like 2547*****123 are skipped.
            if (callbackPhone != null && callbackPhone.matches("\\+?\\d{9,15}")
                    && !samePhone(callbackPhone, p.getPhoneNumber())) {
                return review(p, "Callback phone does not match the number the prompt was sent to", evidence);
            }
            if (cleanReceipt != null
                    && paymentRepository.existsByMpesaReceiptNumberAndIdNot(cleanReceipt, p.getId())) {
                return review(p, "Receipt " + cleanReceipt + " is already recorded on another payment", evidence);
            }
            if (p.getBooking() == null) {
                return settleQuote(p, cleanReceipt, evidence);
            }

            // Cancelled bookings are soft-deleted, so this lookup is empty for them.
            Booking b = bookingRepository.findByIdAndDeletedFalseForUpdate(p.getBooking().getId()).orElse(null);
            if (b == null) {
                return review(p, "Booking was cancelled or removed; customer was charged", evidence);
            }

            if (b.getBalanceAmount() == null || p.getAmount().compareTo(b.getBalanceAmount()) > 0) {
                return review(p, "Amount exceeds the booking's outstanding balance of "
                        + b.getBalanceAmount(), evidence);
            }

            if (b.getStatus() == BookingStatus.CANCELLED || b.getStatus() == BookingStatus.NO_SHOW
                    || b.getStatus() == BookingStatus.COMPLETED || b.getStatus() == BookingStatus.EXPIRED) {
                return review(p, "Booking is " + b.getStatus()
                        + "; money received needs manual handling or a refund", evidence);
            }

            // M-Pesa transactions are KES-only.
            // Never settle a KES charge against a booking priced in another currency.
            if (!"KES".equalsIgnoreCase(b.getCurrency())) {
                return review(p, "Booking is priced in " + b.getCurrency()
                        + " but the M-Pesa charge was in KES", evidence);
            }


            try {
                b.recordPayment(p.getAmount(), cleanReceipt != null ? cleanReceipt : p.getCheckoutRequestId());
            } catch (IllegalArgumentException | IllegalStateException e) {
                return review(p, "Booking rejected the payment: " + e.getMessage(), evidence);
            }

            p.markSuccess(cleanReceipt, evidence);
            paymentRepository.save(p);
            bookingRepository.save(b);

            log.info("M-Pesa payment settled. paymentId={} bookingId={} amount={} receipt={} bookingStatus={} balance={}",
                    p.getId(), b.getId(), p.getAmount(), cleanReceipt, b.getStatus(), b.getBalanceAmount());
            return Outcome.SETTLED;
        });
    }

    // ── Failure / expiry ─────────────────────────────────────────────────────

    /** Daraja has confirmed the charge did NOT succeed (or the request never reached the customer). */
    public Outcome applyFailure(UUID paymentId, int resultCode, String description, String evidence) {
        return transactionTemplate.execute(tx -> {
            Payment p = lock(paymentId);
            if (p.getStatus() != PaymentStatus.PENDING) {
                return Outcome.ALREADY_FINAL;
            }
            if (resultCode == 1032) {
                p.markCancelled(evidence);
                paymentRepository.save(p);
                return Outcome.CANCELLED;
            }
            if (resultCode == 1037) {
                p.markExpired(description, evidence);
                paymentRepository.save(p);
                return Outcome.EXPIRED;
            }
            p.markFailed(resultCode, description, evidence);
            paymentRepository.save(p);
            log.info("Payment failed. paymentId={} code={} desc={}", paymentId, resultCode, description);
            return Outcome.FAILED;
        });
    }

    // ── Review ───────────────────────────────────────────────────────────────

    /** Used by the sweep when an attempt cannot be resolved automatically. */
    public void flagForReview(UUID paymentId, String reason) {
        flagForReview(paymentId, reason, null);
    }

    public void flagForReview(UUID paymentId, String reason, String evidence) {
        transactionTemplate.executeWithoutResult(tx -> {
            Payment p = lock(paymentId);
            if (p.getStatus() == PaymentStatus.SUCCESS || p.getStatus() == PaymentStatus.REFUNDED
                    || p.getStatus() == PaymentStatus.REQUIRES_REVIEW) {
                return;
            }
            review(p, reason, evidence);
        });
    }

    // ── Bookkeeping ──────────────────────────────────────────────────────────

    /** Records that we asked Daraja and it had no final answer yet. */
    public void touch(UUID paymentId) {
        transactionTemplate.executeWithoutResult(tx -> {
            Payment p = lock(paymentId);
            if (p.getStatus() == PaymentStatus.PENDING) {
                p.setLastReconciledAt(OffsetDateTime.now());
                p.setReconcileAttempts(p.getReconcileAttempts() + 1);
                paymentRepository.save(p);
            }
        });
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private Outcome settleQuote(Payment p, String receipt, String evidence) {
        EnquiryQuote quote = p.getQuote();
        TourEnquiry enquiry = enquiryRepository
                .findByIdForUpdate(quote.getEnquiry().getId())
                .orElse(null);

        if (enquiry == null) {
            return review(p, "Enquiry not found; customer was charged", evidence);
        }
        if (enquiry.getBookingReference() != null) {
            return review(p, "Booking " + enquiry.getBookingReference()
                    + " was created while this payment was in progress", evidence);
        }
        if (quote.getStatus() != QuoteStatus.ACCEPTED) {
            return review(p, "Quote is " + quote.getStatus() + "; customer was charged", evidence);
        }

        BigDecimal verified = submissionRepository.sumVerifiedForQuote(
                quote.getId(), PaymentSubmissionStatus.VERIFIED);
        if (verified == null) verified = BigDecimal.ZERO;
        if (verified.add(p.getAmount()).compareTo(quote.getTotalPrice()) > 0) {
            return review(p, "Payment would exceed the quote total", evidence);
        }

        // A sweep can settle before the callback, leaving no receipt.
        String reference = receipt != null ? receipt
                : "STK" + p.getId().toString().replace("-", "")
                .substring(0, 7).toUpperCase(Locale.ROOT);

        if (submissionRepository.existsByChannelAndReferenceCodeAndStatusNot(
                PaymentChannel.MPESA, reference, PaymentSubmissionStatus.REJECTED)) {
            return review(p, "Code " + reference + " is already on a payment claim", evidence);
        }

        PaymentSubmission s = PaymentSubmission.builder()
                .quote(quote)
                .channel(PaymentChannel.MPESA)
                .referenceCode(reference)
                .amountPaid(p.getAmount())
                .payerName(enquiry.getFullName())
                .status(PaymentSubmissionStatus.VERIFIED)
                .build();
        s.setVerifiedAmount(p.getAmount());
        s.setVerifiedBy("SYSTEM:MPESA");
        s.setVerifiedAt(Instant.now());
        s.setVerificationNote("Confirmed by STK query, payment " + p.getId());
        submissionRepository.save(s);

        p.markSuccess(receipt, evidence);
        paymentRepository.save(p);

        log.info("M-Pesa quote payment settled. paymentId={} quoteId={} amount={}",
                p.getId(), quote.getId(), p.getAmount());
        return Outcome.SETTLED;
    }

    private Payment lock(UUID paymentId) {
        return paymentRepository.findByIdForUpdate(paymentId)
                .orElseThrow(() -> new IllegalStateException("Payment not found: " + paymentId));
    }

    private Outcome review(Payment p, String reason, String evidence) {
        p.flagForReview(reason);
        if (evidence != null) p.setRawCallbackPayload(evidence);
        paymentRepository.save(p);
        log.error("M-PESA PAYMENT REQUIRES REVIEW. paymentId={} bookingId={} amount={} reason={}",
                p.getId(), p.getBooking() != null ? p.getBooking().getId() : null, p.getAmount(), reason);
        return Outcome.REVIEW; // commit, never throw: the evidence must be kept
    }

    /** Real M-Pesa receipts are 10 upper-case letters/digits. Anything else from a callback is ignored. */
    private static String cleanReceipt(String r) {
        if (r == null) return null;
        String t = r.trim().toUpperCase();
        return t.matches("[A-Z0-9]{10}") ? t : null;
    }

    /** Compare the last 9 digits so 07xx, 2547xx and +2547xx all match. */
    private static boolean samePhone(String a, String b) {
        String x = digits(a);
        String y = digits(b);
        if (x.length() < 9 || y.length() < 9) return false;
        return x.substring(x.length() - 9).equals(y.substring(y.length() - 9));
    }

    private static String digits(String s) {
        return s == null ? "" : s.replaceAll("\\D", "");
    }
}