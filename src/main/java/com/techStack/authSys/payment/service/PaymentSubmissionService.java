package com.techStack.authSys.payment.service;

import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.booking.models.BookingStatus;
import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.common.exception.CustomException;
import com.techStack.authSys.common.exception.ResourceNotFoundException;
import com.techStack.authSys.payment.dto.request.RejectPaymentRequest;
import com.techStack.authSys.payment.dto.request.SubmitPaymentRequest;
import com.techStack.authSys.payment.dto.request.VerifyPaymentRequest;
import com.techStack.authSys.payment.dto.response.PaymentSubmissionResponse;
import com.techStack.authSys.payment.models.PaymentChannel;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.repository.PaymentSubmissionRepository;
import com.techStack.authSys.tour.models.*;
import com.techStack.authSys.tour.notification.EnquiryNotificationService;
import com.techStack.authSys.tour.repository.EnquiryQuoteRepository;
import com.techStack.authSys.tour.services.EnquiryActivityService;
import com.techStack.authSys.tour.services.EnquiryOwnershipGuard;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

@Slf4j
@Service
@RequiredArgsConstructor
public class PaymentSubmissionService {

    /** M-Pesa transaction codes are 10 upper-case letters/digits. Check against a few real statement lines. */
    private static final Pattern MPESA_CODE = Pattern.compile("^[A-Z0-9]{10}$");

    private final PaymentSubmissionRepository paymentSubmissionRepository;
    private final PaymentRepository paymentRepository;
    private final EnquiryQuoteRepository quoteRepository;
    private final BookingRepository bookingRepository;
    private final EnquiryOwnershipGuard ownershipGuard;
    private final EnquiryActivityService activityService;
    private final EnquiryNotificationService notificationService;
    private final TransactionTemplate transactionTemplate;

    /**
     * When true (default), the admin who created or sent a quote cannot verify its payment.
     * Set app.payments.require-second-verifier=false only for a single-admin business; a
     * self-verification is then written to the audit trail.
     */
    @Value("${app.payments.require-second-verifier:true}")
    private boolean requireSecondVerifier;

    // ── Customer: submit a claim ─────────────────────────────────────────────

    /**
     * Customer submits a payment claim. This NEVER marks the payment as verified:
     * it only records the claim and notifies admin. Only verifyPayment() can
     * move a submission to VERIFIED.
     */
    public Mono<PaymentSubmissionResponse> submitPayment(
            UUID enquiryId, UUID quoteId, String customerId, SubmitPaymentRequest req
    ) {
        record Submitted(PaymentSubmission submission, TourEnquiry enquiry, String tourName, boolean isBalance) {}

        final String ref = req.referenceCode().trim().toUpperCase(Locale.ROOT);

        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {
                    TourEnquiry enquiry = ownershipGuard.mustFindOwnedBy(enquiryId, customerId);

                    EnquiryQuote quote = quoteRepository.findByIdAndEnquiryId(quoteId, enquiryId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Quote not found: " + quoteId));

                    if (quote.getStatus() != QuoteStatus.ACCEPTED) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Payment can only be submitted for an accepted quote. Current status: " + quote.getStatus());
                    }

                    if (req.channel() == PaymentChannel.MPESA && !MPESA_CODE.matcher(ref).matches()) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "M-Pesa transaction codes are 10 letters and digits, for example QGH7XYZ123.");
                    }

                    // The same transaction code can never back two claims (rejected claims excepted,
                    // so a customer can correct a typo). A DB unique index backs this up.
                    if (paymentRepository.existsByQuoteIdAndStatus(quote.getId(), PaymentStatus.PENDING)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "An M-Pesa prompt is still open for this quote. Please wait for it to finish.");
                    }
                    if (paymentSubmissionRepository.existsByChannelAndReferenceCodeAndStatusNot(
                            req.channel(), ref, PaymentSubmissionStatus.REJECTED)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This transaction code has already been used.");
                    }

                    if (paymentSubmissionRepository.existsByQuoteIdAndStatus(
                            quote.getId(), PaymentSubmissionStatus.PENDING_VERIFICATION)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "A payment submission for this quote is already awaiting verification.");
                    }

                    // What can still be paid: the booking balance once a booking exists,
                    // otherwise the quote total minus everything already verified.
                    Booking existingBooking = null;
                    BigDecimal maxAllowed;

                    if (enquiry.getBookingReference() != null) {
                        existingBooking = bookingRepository
                                .findByBookingReferenceAndDeletedFalse(enquiry.getBookingReference())
                                .orElseThrow(() -> new CustomException(HttpStatus.INTERNAL_SERVER_ERROR,
                                        "Enquiry references booking " + enquiry.getBookingReference() + " but it wasn't found"));

                        if (existingBooking.getStatus() == BookingStatus.CANCELLED
                                || existingBooking.getStatus() == BookingStatus.NO_SHOW) {
                            throw new CustomException(HttpStatus.CONFLICT,
                                    "This booking is " + existingBooking.getStatus().name().toLowerCase(Locale.ROOT)
                                            + ". Please contact us.");
                        }
                        if (existingBooking.getBalanceAmount().signum() <= 0) {
                            throw new CustomException(HttpStatus.BAD_REQUEST, "This booking is already fully paid.");
                        }
                        maxAllowed = existingBooking.getBalanceAmount();
                    } else {
                        BigDecimal alreadyVerified = paymentSubmissionRepository
                                .sumVerifiedForQuote(quote.getId(), PaymentSubmissionStatus.VERIFIED);
                        maxAllowed = quote.getTotalPrice().subtract(alreadyVerified);
                        if (maxAllowed.signum() <= 0) {
                            throw new CustomException(HttpStatus.BAD_REQUEST, "This quote is already fully paid.");
                        }
                    }

                    if (req.amountPaid().compareTo(maxAllowed) > 0) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Amount exceeds what is currently due ("
                                        + quote.getCurrency().name() + " " + maxAllowed.toPlainString() + "). "
                                        + "Please check the amount and try again.");
                    }

                    PaymentSubmission submission = PaymentSubmission.builder()
                            .quote(quote)
                            .channel(req.channel())
                            .referenceCode(ref)
                            .amountPaid(req.amountPaid())
                            .payerName(req.payerName())
                            .relatedBookingId(existingBooking != null ? existingBooking.getId() : null)
                            .relatedBookingReference(existingBooking != null ? existingBooking.getBookingReference() : null)
                            .status(PaymentSubmissionStatus.PENDING_VERIFICATION)
                            .build();

                    try {
                        // flush now so the unique indexes fire inside this transaction
                        submission = paymentSubmissionRepository.saveAndFlush(submission);
                    } catch (DataIntegrityViolationException e) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This transaction code was already submitted, or another payment for this quote "
                                        + "is awaiting verification.");
                    }

                    String tourName = enquiry.getTour().getName();
                    boolean isBalance = existingBooking != null;

                    activityService.log(
                            enquiry, ActorType.CUSTOMER, customerId,
                            ActivityAction.PAYMENT_SUBMITTED, null, null,
                            (isBalance ? "Balance payment" : "Payment") + " claim submitted, ref "
                                    + ref + " for " + req.amountPaid()
                    );

                    return new Submitted(submission, enquiry, tourName, isBalance);
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(result -> notificationService
                        .sendPaymentSubmittedAdminAlert(result.submission(), result.enquiry(), result.tourName(), result.isBalance())
                        .thenReturn(result.submission()))
                .map(s -> toResponse(s, true));
    }

    // ── Admin: queues ────────────────────────────────────────────────────────

    /** Admin lists all pending payment claims: the verification queue. */
    public Mono<Page<PaymentSubmissionResponse>> listPending(Pageable pageable) {
        return Mono.fromCallable(() -> paymentSubmissionRepository
                        .findAllByStatus(PaymentSubmissionStatus.PENDING_VERIFICATION, pageable)
                        .map(s -> toResponse(s, false)))
                .subscribeOn(Schedulers.boundedElastic());
    }

    public Mono<Page<PaymentSubmissionResponse>> listByView(String view, Pageable pageable) {
        return Mono.fromCallable(() -> {
                    Page<PaymentSubmission> page = switch (view) {
                        case "pending" -> paymentSubmissionRepository
                                .findAllByStatus(PaymentSubmissionStatus.PENDING_VERIFICATION, pageable);
                        case "awaiting-booking" -> paymentSubmissionRepository.findVerifiedAwaitingBooking(pageable);
                        default -> throw new CustomException(HttpStatus.BAD_REQUEST, "Unknown view: " + view);
                    };
                    return page.map(s -> toResponse(s, false));
                })
                .subscribeOn(Schedulers.boundedElastic());
    }

    // ── Admin: verify / reject ───────────────────────────────────────────────

    /**
     * Admin confirms the payment actually landed, recording the amount that
     * really appears on the bank or M-Pesa statement (never the customer's claim).
     */
    public Mono<PaymentSubmissionResponse> verifyPayment(
            UUID submissionId, String adminId, VerifyPaymentRequest req) {
        record Verified(
                PaymentSubmission submission, TourEnquiry enquiry, String tourName,
                boolean appliedToBooking, String bookingReference, BigDecimal remainingBalance
        ) {}

        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {

                    PaymentSubmission submission = paymentSubmissionRepository.findByIdWithQuote(submissionId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Payment submission not found: " + submissionId));

                    if (submission.getStatus() != PaymentSubmissionStatus.PENDING_VERIFICATION) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Only a pending submission can be verified. Current status: " + submission.getStatus());
                    }

                    EnquiryQuote quote = submission.getQuote();

                    // Four-eyes: whoever prepared the quote should not also confirm its money.
                    boolean preparedByVerifier = adminId.equals(quote.getCreatedByAdminId())
                            || adminId.equals(quote.getSentByAdminId());
                    if (preparedByVerifier && requireSecondVerifier) {
                        throw new CustomException(HttpStatus.FORBIDDEN,
                                "You prepared this quote, so another admin must verify its payment.");
                    }

                    BigDecimal received = req.receivedAmount();
                    if (received.compareTo(submission.getAmountPaid()) > 0) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Received amount cannot exceed the amount claimed.");
                    }

                    BigDecimal verifiedSoFar = paymentSubmissionRepository
                            .sumVerifiedForQuote(quote.getId(), PaymentSubmissionStatus.VERIFIED);
                    if (verifiedSoFar.add(received).compareTo(quote.getTotalPrice()) > 0) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "Verifying this amount would exceed the quote total.");
                    }

                    submission.setVerifiedAmount(received);
                    submission.setVerificationNote(req.note());
                    submission.setStatus(PaymentSubmissionStatus.VERIFIED);
                    submission.setVerifiedBy(adminId);
                    submission.setVerifiedAt(Instant.now());
                    paymentSubmissionRepository.save(submission);

                    TourEnquiry enquiry = quote.getEnquiry();
                    String tourName = enquiry.getTour().getName();
                    String selfNote = preparedByVerifier ? " [self-verified: second verifier not required by configuration]" : "";

                    boolean appliedToBooking = false;
                    String bookingReference = null;
                    BigDecimal remainingBalance = null;

                    if (submission.getRelatedBookingId() != null) {
                        Booking booking = bookingRepository.findByIdAndDeletedFalse(submission.getRelatedBookingId())
                                .orElseThrow(() -> new CustomException(HttpStatus.INTERNAL_SERVER_ERROR,
                                        "Related booking not found: " + submission.getRelatedBookingId()));

                        try {
                            booking.recordPayment(received, submission.getReferenceCode());
                        } catch (IllegalArgumentException | IllegalStateException e) {
                            throw new CustomException(HttpStatus.CONFLICT, e.getMessage());
                        }
                        bookingRepository.save(booking);

                        appliedToBooking = true;
                        bookingReference = booking.getBookingReference();
                        remainingBalance = booking.getBalanceAmount();

                        activityService.log(
                                enquiry, ActorType.ADMIN, adminId,
                                ActivityAction.PAYMENT_VERIFIED, null, null,
                                "Balance payment of " + received + " verified and applied to booking "
                                        + bookingReference + ", remaining balance " + remainingBalance + selfNote
                        );
                    } else {
                        activityService.log(
                                enquiry, ActorType.ADMIN, adminId,
                                ActivityAction.PAYMENT_VERIFIED, null, null,
                                "Payment of " + received + " verified for quote " + quote.getId() + selfNote
                        );
                    }

                    return new Verified(submission, enquiry, tourName, appliedToBooking, bookingReference, remainingBalance);
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(v -> {
                    Mono<Void> notify = v.appliedToBooking()
                            ? notificationService.sendBalancePaymentConfirmed(
                            v.enquiry(), v.tourName(), v.submission(), v.bookingReference(), v.remainingBalance())
                            : notificationService.sendPaymentVerifiedCustomerNotice(v.enquiry(), v.tourName(), v.submission());
                    return notify.thenReturn(v.submission());
                })
                .map(s -> toResponse(s, false));
    }

    /** Admin rejects a claim: wrong amount, unmatched reference, etc. The reason is shown to the customer. */
    public Mono<PaymentSubmissionResponse> rejectPayment(UUID submissionId, String adminId, RejectPaymentRequest req) {
        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {
                    PaymentSubmission submission = paymentSubmissionRepository.findByIdWithQuote(submissionId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Payment submission not found: " + submissionId));

                    if (submission.getStatus() != PaymentSubmissionStatus.PENDING_VERIFICATION) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "Only a pending submission can be rejected. Current status: " + submission.getStatus());
                    }

                    submission.setStatus(PaymentSubmissionStatus.REJECTED);
                    submission.setVerifiedBy(adminId);
                    submission.setVerifiedAt(Instant.now());
                    submission.setRejectionReason(req.reason());
                    paymentSubmissionRepository.save(submission);

                    TourEnquiry enquiry = submission.getQuote().getEnquiry();

                    activityService.log(
                            enquiry, ActorType.ADMIN, adminId,
                            ActivityAction.PAYMENT_REJECTED, null, null,
                            "Payment claim rejected: " + req.reason()
                    );

                    return submission;
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .map(s -> toResponse(s, false));
    }

    // ── Customer: own claims ─────────────────────────────────────────────────

    /** Customer sees the payment claims for their own enquiry only, without internal fields. */
    public Mono<List<PaymentSubmissionResponse>> listForEnquiry(UUID enquiryId, String customerId) {
        return Mono.fromCallable(() -> {
                    ownershipGuard.mustFindOwnedBy(enquiryId, customerId); // throws if not theirs
                    return paymentSubmissionRepository.findAllByEnquiryId(enquiryId).stream()
                            .map(s -> toResponse(s, true)).toList();
                })
                .subscribeOn(Schedulers.boundedElastic());
    }

    // ── Mapping ──────────────────────────────────────────────────────────────

    /** forCustomer hides who verified the payment and the staff's private verification note. */
    private PaymentSubmissionResponse toResponse(PaymentSubmission s, boolean forCustomer) {
        EnquiryQuote quote = s.getQuote();
        TourEnquiry enquiry = quote.getEnquiry();
        Tour tour = enquiry.getTour();
        return new PaymentSubmissionResponse(
                s.getId(), quote.getId(), enquiry.getId(), tour.getId(),
                enquiry.getFullName(), tour.getName(),
                s.getChannel(), s.getReferenceCode(), s.getAmountPaid(), s.getVerifiedAmount(),
                quote.getTotalPrice(), quote.getCurrency().name(),
                quote.getAdultCount(), quote.getChildCount(), s.getPayerName(),
                s.getStatus(), forCustomer ? null : s.getVerifiedBy(), s.getVerifiedAt(),
                s.getRejectionReason(), forCustomer ? null : s.getVerificationNote(),
                enquiry.getBookingReference(), s.getCreatedDate(),
                s.getRelatedBookingReference() != null
        );
    }
}