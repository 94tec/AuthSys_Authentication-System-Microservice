
package com.techStack.authSys.payment.service;

import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.booking.models.BookingStatus;
import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.common.exception.CustomException;
import com.techStack.authSys.common.exception.ResourceNotFoundException;
import com.techStack.authSys.payment.dto.request.StkPushRequest;
import com.techStack.authSys.payment.dto.response.*;
import com.techStack.authSys.payment.models.Payment;
import com.techStack.authSys.payment.models.PaymentMethod;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.repository.PaymentSubmissionRepository;
import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.QuoteStatus;
import com.techStack.authSys.tour.models.TourEnquiry;
import com.techStack.authSys.tour.repository.EnquiryQuoteRepository;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Customer-facing M-Pesa payments: initiation, status polling, history, stats.
 *
 * A prompt can pay either:
 *
 * 1. A BALANCE on an existing booking.
 * 2. A DEPOSIT/payment on an ACCEPTED QUOTE before a booking exists.
 *
 * Quote payments are recorded against the quote. No booking seat is held;
 * staff create the booking after payment verification.
 *
 * Settlement (the only code that marks a payment SUCCESS) lives in
 * MpesaSettlementService and is driven by MpesaReconciliationService
 * after Daraja confirms the transaction.
 *
 * Security and payment rules:
 * - KES only.
 * - Whole-KES amounts only.
 * - Amount cannot exceed the outstanding balance.
 * - Minimum confirmation payment for pending bookings.
 * - Expired payment windows cannot receive new prompts.
 * - Maximum five booking payment attempts per hour.
 * - One open prompt per booking or quote.
 * - Ownership is checked before payment initiation.
 * - Daraja HTTP calls never execute inside database transactions.
 * - Ambiguous network outcomes are never automatically marked FAILED.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class PaymentService {

    private static final String KES = "KES";
    private static final int MAX_ATTEMPTS_PER_HOUR = 5;

    // field (import org.springframework.beans.factory.annotation.Value)
    @Value("${app.payments.deposit-percent:100}")
    private BigDecimal depositPercent;

    /**
     * Daraja account reference, limited to 12 characters.
     */
    private record PaymentAttempt(
            UUID paymentId,
            String reference,
            BigDecimal amount
    ) {}

    private final PaymentRepository paymentRepository;
    private final BookingRepository bookingRepository;
    private final EnquiryQuoteRepository quoteRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final PaymentSubmissionRepository submissionRepository;

    private final MpesaService mpesaService;
    private final MpesaSettlementService settlement;
    private final TransactionTemplate transactionTemplate;


    // ── Initiate ─────────────────────────────────────────────────────────────

    public Mono<StkPushResponse> initiateMpesaPayment(
            StkPushRequest req,
            String customerId
    ) {
        return Mono.fromCallable(() ->
                        transactionTemplate.execute(tx -> createAttempt(req, customerId))
                )
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(attempt ->
                        mpesaService.initiateStkPush(
                                        req.phoneNumber(),
                                        attempt.amount(),
                                        attempt.reference(),
                                        req.description()
                                )
                                .flatMap(response -> onDarajaResponse(attempt, response))
                                .onErrorResume(CustomException.class, Mono::error)
                                .onErrorResume(WebClientResponseException.class, e ->
                                        e.getStatusCode().is4xxClientError()
                                                ? rejected(attempt, e)
                                                : ambiguous(attempt, e)
                                )
                                .onErrorResume(e -> ambiguous(attempt, e))
                );
    }


    // ── Create payment attempt ──────────────────────────────────────────────

    private PaymentAttempt createAttempt(
            StkPushRequest req,
            String customerId
    ) {
        return req.bookingId() != null
                ? createBookingAttempt(req, customerId)
                : createQuoteAttempt(req, customerId);
    }


    /**
     * Balance payment on an existing booking.
     *
     * The booking row is locked to prevent concurrent payment attempts
     * from exceeding the outstanding balance.
     */
    private PaymentAttempt createBookingAttempt(
            StkPushRequest req,
            String customerId
    ) {

        Booking booking = bookingRepository
                .findByIdAndDeletedFalseForUpdate(req.bookingId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        HttpStatus.NOT_FOUND,
                        "Booking not found: " + req.bookingId()
                ));

        // IDOR protection: do not reveal another customer's booking.
        if (!booking.getCustomerId().equals(customerId)) {
            throw new ResourceNotFoundException(
                    HttpStatus.NOT_FOUND,
                    "Booking not found: " + req.bookingId()
            );
        }

        // Only these booking states may receive payments.
        if (booking.getStatus() != BookingStatus.PENDING_PAYMENT
                && booking.getStatus() != BookingStatus.CONFIRMED) {

            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "This booking cannot receive payments. Current status: "
                            + booking.getStatus()
            );
        }

        // M-Pesa is KES only.
        requireKes(String.valueOf(booking.getCurrency()));

        /*
         * An expired payment hold blocks new payment prompts
         * while a booking is still awaiting its confirmation payment.
         *
         * Confirmed bookings can still receive balance payments.
         */
        if (booking.getStatus() == BookingStatus.PENDING_PAYMENT
                && booking.isHoldExpired(Instant.now())) {

            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "The payment window for this booking has ended. "
                            + "Please contact us."
            );
        }

        BigDecimal balance = booking.getBalanceAmount();

        if (balance == null || balance.signum() <= 0) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "This booking is already fully paid."
            );
        }

        BigDecimal amount = validateAmount(
                req.amount(),
                balance,
                "the outstanding balance"
        );

        /*
         * Enforce the minimum next payment only for bookings
         * that are still awaiting their initial confirmation payment.
         */
        if (booking.getStatus() == BookingStatus.PENDING_PAYMENT) {

            BigDecimal minimum = booking.minimumNextPayment()
                    .setScale(0, RoundingMode.CEILING);

            if (amount.compareTo(minimum) < 0) {
                throw new CustomException(
                        HttpStatus.BAD_REQUEST,
                        "The minimum payment to confirm this booking is KES "
                                + minimum.toPlainString() + "."
                );
            }
        }

        // One pending attempt per booking.
        if (paymentRepository.existsByBookingIdAndStatus(
                booking.getId(),
                PaymentStatus.PENDING
        )) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "A payment is already awaiting confirmation. "
                            + "Please complete it or wait a few minutes."
            );
        }

        // Rate limit: maximum five attempts within one hour.
        long recentAttempts =
                paymentRepository.countByBookingIdAndInitiatedAtAfter(
                        booking.getId(),
                        OffsetDateTime.now().minusHours(1)
                );

        if (recentAttempts >= MAX_ATTEMPTS_PER_HOUR) {
            throw new CustomException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "Too many payment attempts. "
                            + "Please wait a while, or contact us."
            );
        }

        Payment payment = paymentRepository.saveAndFlush(
                Payment.builder()
                        .booking(booking)
                        .customerId(customerId)
                        .amount(amount)
                        .currency(KES)
                        .method(PaymentMethod.MPESA)
                        .status(PaymentStatus.PENDING)
                        .phoneNumber(req.phoneNumber())
                        .build()
        );

        return new PaymentAttempt(
                payment.getId(),
                "BK-" + shortId(booking.getId()),
                payment.getAmount()
        );
    }


    /**
     * Payment on an accepted quote before a booking exists.
     *
     * The enquiry row is locked to serialize quote-payment attempts.
     */

    /**
     * Payment on an accepted quote before a booking exists.
     *
     * Lock order:
     * 1. Read quote to identify its enquiry.
     * 2. Lock enquiry.
     * 3. Reload and lock quote.
     *
     * All payment operations for the same enquiry should follow
     * the same lock order.
     */

    /**
     * Payment on an accepted quote before a booking exists.
     *
     * Lock order:
     * 1. Read quote to identify its enquiry.
     * 2. Lock enquiry.
     * 3. Reload and lock quote.
     *
     * All payment operations for the same enquiry should follow
     * the same lock order.
     */
    private PaymentAttempt createQuoteAttempt(
            StkPushRequest req,
            String customerId
    ) {

        // 1. Initial lookup: identify the parent enquiry.
        EnquiryQuote initialQuote = quoteRepository.findById(req.quoteId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        HttpStatus.NOT_FOUND,
                        "Quote not found: " + req.quoteId()
                ));

        UUID enquiryId = initialQuote.getEnquiry().getId();

        // 2. Lock the enquiry to serialize payments and conversions.
        TourEnquiry enquiry = enquiryRepository
                .findByIdForUpdate(enquiryId)
                .orElseThrow(() -> new ResourceNotFoundException(
                        HttpStatus.NOT_FOUND,
                        "Quote not found: " + req.quoteId()
                ));

        // 3. Ownership check before further processing.
        if (!customerId.equals(enquiry.getUserId())) {
            throw new ResourceNotFoundException(
                    HttpStatus.NOT_FOUND,
                    "Quote not found: " + req.quoteId()
            );
        }

        // 4. Reload and lock the quote after acquiring the enquiry lock.
        EnquiryQuote quote = quoteRepository
                .findByIdForUpdate(req.quoteId())
                .filter(q -> q.getEnquiry().getId().equals(enquiryId))
                .orElseThrow(() -> new ResourceNotFoundException(
                        HttpStatus.NOT_FOUND,
                        "Quote not found: " + req.quoteId()
                ));

        // 5. Only accepted quotes can receive payments.
        if (quote.getStatus() != QuoteStatus.ACCEPTED) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "Only an accepted quote can be paid."
            );
        }

        // 6. Do not accept quote payments after booking conversion.
        if (enquiry.getBookingReference() != null) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "This trip already has a booking. "
                            + "Please pay from My bookings."
            );
        }

        // 7. M-Pesa supports KES payments only.
        requireKes(
                quote.getCurrency() != null
                        ? quote.getCurrency().name()
                        : null
        );

        // 8. Calculate verified manual payments.
        BigDecimal verified = submissionRepository.sumVerifiedForQuote(
                quote.getId(),
                PaymentSubmissionStatus.VERIFIED
        );

        if (verified == null) {
            verified = BigDecimal.ZERO;
        }

        BigDecimal due = quote.getTotalPrice().subtract(verified);

        if (due.signum() <= 0) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "This quote is already fully paid."
            );
        }

        // 9. Validate requested amount against the remaining balance.
        BigDecimal amount = validateAmount(
                req.amount(),
                due,
                "the amount still due"
        );

        BigDecimal deposit = quote.getTotalPrice()
                .multiply(depositPercent)
                .divide(BigDecimal.valueOf(100), 2, RoundingMode.HALF_UP);

        BigDecimal minimum = deposit.subtract(verified)
                .setScale(0, RoundingMode.CEILING)
                .min(due.setScale(0, RoundingMode.FLOOR));

        if (amount.compareTo(minimum) < 0) {
            throw new CustomException(HttpStatus.BAD_REQUEST,
                    "The minimum payment is KES " + minimum.toPlainString() + ".");
        }

        // 10. Prevent concurrent M-Pesa and manual payment attempts.
        boolean mpesaPending = paymentRepository.existsByQuoteIdAndStatus(
                quote.getId(),
                PaymentStatus.PENDING
        );

        boolean manualPending = submissionRepository.existsByQuoteIdAndStatus(
                quote.getId(),
                PaymentSubmissionStatus.PENDING_VERIFICATION
        );

        if (mpesaPending || manualPending) {
            throw new CustomException(
                    HttpStatus.CONFLICT,
                    "A payment for this quote is already awaiting confirmation. "
                            + "Please wait for it to finish."
            );
        }

        // 11. Persist the M-Pesa payment attempt.
        Payment payment = paymentRepository.saveAndFlush(
                Payment.builder()
                        .quote(quote)
                        .customerId(customerId)
                        .amount(amount)
                        .currency(KES)
                        .method(PaymentMethod.MPESA)
                        .status(PaymentStatus.PENDING)
                        .phoneNumber(req.phoneNumber())
                        .build()
        );

        log.info(
                "Quote M-Pesa payment attempt created. paymentId={} quoteId={} "
                        + "enquiryId={} customerId={} amount={} remainingDue={}",
                payment.getId(),
                quote.getId(),
                enquiry.getId(),
                customerId,
                amount,
                due
        );

        return new PaymentAttempt(
                payment.getId(),
                "QT-" + shortId(quote.getId()),
                payment.getAmount()
        );
    }

    // ── Validation ──────────────────────────────────────────────────────────

    private static void requireKes(String currency) {
        if (!KES.equalsIgnoreCase(currency)) {
            throw new CustomException(
                    HttpStatus.BAD_REQUEST,
                    "M-Pesa can only be used for amounts in KES. "
                            + "Please pay by bank transfer."
            );
        }
    }


    private static BigDecimal validateAmount(
            BigDecimal amount,
            BigDecimal max,
            String what
    ) {

        if (amount == null || amount.signum() <= 0) {
            throw new CustomException(
                    HttpStatus.BAD_REQUEST,
                    "Payment amount must be greater than zero."
            );
        }

        if (amount.stripTrailingZeros().scale() > 0) {
            throw new CustomException(
                    HttpStatus.BAD_REQUEST,
                    "M-Pesa payments must be whole Kenyan shillings."
            );
        }

        if (amount.compareTo(max) > 0) {
            throw new CustomException(
                    HttpStatus.BAD_REQUEST,
                    "That is more than " + what
                            + " (KES " + max.toPlainString() + ")."
            );
        }

        return amount.setScale(2);
    }


    private static String shortId(UUID id) {
        return id.toString()
                .substring(0, 8)
                .toUpperCase();
    }


    // ── Daraja response ─────────────────────────────────────────────────────

    private Mono<StkPushResponse> onDarajaResponse(
            PaymentAttempt attempt,
            Map<String, Object> response
    ) {

        String code = Objects.toString(
                response.get("ResponseCode"),
                null
        );

        if (!"0".equals(code)) {

            String desc = Objects.toString(
                    response.getOrDefault(
                            "errorMessage",
                            response.get("ResponseDescription")
                    ),
                    "Safaricom rejected the STK request."
            );

            log.error(
                    "STK push rejected. paymentId={} response={}",
                    attempt.paymentId(),
                    response
            );

            return Mono.fromCallable(() ->
                            settlement.applyFailure(
                                    attempt.paymentId(),
                                    -1,
                                    desc,
                                    response.toString()
                            )
                    )
                    .subscribeOn(Schedulers.boundedElastic())
                    .then(Mono.<StkPushResponse>error(
                            new CustomException(
                                    HttpStatus.BAD_GATEWAY,
                                    "M-Pesa initiation failed: " + desc
                            )
                    ));
        }

        String checkoutId = Objects.toString(
                response.get("CheckoutRequestID"),
                null
        );

        String merchantId = Objects.toString(
                response.get("MerchantRequestID"),
                null
        );

        if (checkoutId == null || merchantId == null) {

            // Keep PENDING. Reconciliation must investigate.
            log.error(
                    "Incomplete STK response. paymentId={}",
                    attempt.paymentId()
            );

            return Mono.error(new CustomException(
                    HttpStatus.BAD_GATEWAY,
                    "We could not confirm your request with Safaricom. "
                            + "Please check your payment status before trying again."
            ));
        }

        return Mono.fromCallable(() ->
                        transactionTemplate.execute(tx -> {

                            Payment p = paymentRepository
                                    .findById(attempt.paymentId())
                                    .orElseThrow();

                            p.setCheckoutRequestId(checkoutId);
                            p.setMerchantRequestId(merchantId);

                            paymentRepository.save(p);

                            log.info(
                                    "STK push sent. paymentId={} checkoutRequestId={}",
                                    p.getId(),
                                    checkoutId
                            );

                            return StkPushResponse.builder()
                                    .paymentId(p.getId())
                                    .checkoutRequestId(checkoutId)
                                    .phoneNumber(p.getPhoneNumber())
                                    .amount(p.getAmount())
                                    .status(p.getStatus().name())
                                    .message(
                                            "Check your phone and enter your "
                                                    + "M-Pesa PIN to complete payment."
                                    )
                                    .build();
                        })
                )
                .subscribeOn(Schedulers.boundedElastic());
    }


    /**
     * Daraja 4xx: request was definitely rejected.
     */
    private Mono<StkPushResponse> rejected(
            PaymentAttempt attempt,
            WebClientResponseException e
    ) {

        log.error(
                "Daraja rejected STK request. paymentId={} status={} body={}",
                attempt.paymentId(),
                e.getStatusCode(),
                e.getResponseBodyAsString()
        );

        return Mono.fromCallable(() ->
                        settlement.applyFailure(
                                attempt.paymentId(),
                                -1,
                                "Safaricom rejected the request (HTTP "
                                        + e.getStatusCode().value() + ")",
                                e.getResponseBodyAsString()
                        )
                )
                .subscribeOn(Schedulers.boundedElastic())
                .then(Mono.<StkPushResponse>error(
                        new CustomException(
                                HttpStatus.BAD_GATEWAY,
                                "M-Pesa could not start this payment. "
                                        + "Please check the phone number and try again."
                        )
                ));
    }


    /**
     * Timeout / 5xx / network error:
     * Safaricom may have received the request.
     *
     * Never mark the payment FAILED here.
     */
    private Mono<StkPushResponse> ambiguous(
            PaymentAttempt attempt,
            Throwable e
    ) {

        log.error(
                "Ambiguous M-Pesa initiation outcome. paymentId={}",
                attempt.paymentId(),
                e
        );

        return Mono.error(new CustomException(
                HttpStatus.BAD_GATEWAY,
                "We could not confirm whether Safaricom received your request. "
                        + "Please check your payment status before trying again."
        ));
    }


    // ── Status polling ──────────────────────────────────────────────────────

    public Mono<PaymentStatusResponse> getPaymentStatus(
            UUID paymentId,
            String customerId
    ) {

        return Mono.fromCallable(() -> {

            Payment payment = paymentRepository.findById(paymentId)
                    .filter(p -> p.getCustomerId().equals(customerId))
                    .orElseThrow(() -> new ResourceNotFoundException(
                            HttpStatus.NOT_FOUND,
                            "Payment not found: " + paymentId
                    ));

            String message = switch (payment.getStatus()) {

                case PENDING ->
                        "Waiting for your M-Pesa confirmation...";

                case SUCCESS ->
                        "Payment received. Thank you!";

                case FAILED ->
                        "The payment did not go through. You can try again.";

                case CANCELLED ->
                        "You cancelled the payment. You can try again.";

                case EXPIRED ->
                        "The payment prompt timed out. You can try again.";

                case REQUIRES_REVIEW ->
                        "We are confirming this payment with M-Pesa. "
                                + "If you were charged you do not need to pay again; "
                                + "our team will update your booking.";

                case REFUNDED ->
                        "This payment has been refunded.";
            };

            return PaymentStatusResponse.builder()
                    .paymentId(payment.getId())
                    .status(payment.getStatus())
                    .statusDescription(payment.getStatus().getDescription())
                    .mpesaReceiptNumber(payment.getMpesaReceiptNumber())
                    .message(message)
                    .build();

        }).subscribeOn(Schedulers.boundedElastic());
    }


    // ── Reads ───────────────────────────────────────────────────────────────

    public Flux<PaymentResponse> getPaymentsByBooking(UUID bookingId) {

        return Mono.fromCallable(() ->
                        paymentRepository
                                .findByBookingIdOrderByInitiatedAtDesc(bookingId)
                                .stream()
                                .map(this::toResponse)
                                .toList()
                )
                .subscribeOn(Schedulers.boundedElastic())
                .flatMapMany(Flux::fromIterable);
    }


    public Flux<PaymentResponse> getMyPayments(String customerId) {

        return Mono.fromCallable(() ->
                        paymentRepository
                                .findByCustomerIdOrderByInitiatedAtDesc(customerId)
                                .stream()
                                .map(this::toResponse)
                                .toList()
                )
                .subscribeOn(Schedulers.boundedElastic())
                .flatMapMany(Flux::fromIterable);
    }


    // ── Stats ───────────────────────────────────────────────────────────────

    public Mono<PaymentStatsResponse> getStats() {

        return Mono.fromCallable(() -> {

            long pending = paymentRepository.countByStatus(PaymentStatus.PENDING);
            long successful = paymentRepository.countByStatus(PaymentStatus.SUCCESS);
            long failed = paymentRepository.countByStatus(PaymentStatus.FAILED);
            long cancelled = paymentRepository.countByStatus(PaymentStatus.CANCELLED);
            long refunded = paymentRepository.countByStatus(PaymentStatus.REFUNDED);
            long expired = paymentRepository.countByStatus(PaymentStatus.EXPIRED);
            long review = paymentRepository.countByStatus(PaymentStatus.REQUIRES_REVIEW);

            if (review > 0) {
                log.warn(
                        "{} M-Pesa payment(s) are waiting for staff review",
                        review
                );
            }

            return PaymentStatsResponse.builder()
                    .pending(pending)
                    .successful(successful)
                    .failed(failed)
                    .cancelled(cancelled)
                    .refunded(refunded)
                    .totalRevenue(paymentRepository.sumSuccessfulAmount())
                    .totalAttempts(
                            pending + successful + failed
                                    + cancelled + refunded + expired + review
                    )
                    .build();

        }).subscribeOn(Schedulers.boundedElastic());
    }


    // ── Refund (record only) ────────────────────────────────────────────────

    /**
     * RECORDS that booking M-Pesa payments have been refunded.
     *
     * Does not transfer money.
     * Call only after an actual refund has been paid out.
     */
    public Mono<PaymentResponse> processRefund(UUID bookingId) {

        return Mono.fromCallable(() ->
                        transactionTemplate.execute(tx -> {

                            List<Payment> paid =
                                    paymentRepository.findAllByBookingIdAndStatus(
                                            bookingId,
                                            PaymentStatus.SUCCESS
                                    );

                            if (paid.isEmpty()) {
                                throw new ResourceNotFoundException(
                                        HttpStatus.NOT_FOUND,
                                        "No successful payment found for booking: "
                                                + bookingId
                                );
                            }

                            paid.forEach(p -> {
                                p.markRefunded();
                                paymentRepository.save(p);
                            });

                            log.info(
                                    "Recorded refund of {} payment(s) for booking {}",
                                    paid.size(),
                                    bookingId
                            );

                            return toResponse(paid.get(paid.size() - 1));
                        })
                )
                .subscribeOn(Schedulers.boundedElastic());
    }


    // ── Mapping ─────────────────────────────────────────────────────────────

    private PaymentResponse toResponse(Payment p) {

        return PaymentResponse.builder()
                .id(p.getId())
                .bookingId(
                        p.getBooking() != null
                                ? p.getBooking().getId()
                                : null
                )
                .customerId(p.getCustomerId())
                .amount(p.getAmount())
                .currency(p.getCurrency())
                .method(p.getMethod())
                .status(p.getStatus())
                .statusDescription(p.getStatus().getDescription())
                .phoneNumber(p.getPhoneNumber())
                .checkoutRequestId(p.getCheckoutRequestId())
                .merchantRequestId(p.getMerchantRequestId())
                .mpesaReceiptNumber(p.getMpesaReceiptNumber())
                .resultCode(p.getResultCode())
                .resultDescription(p.getResultDescription())
                .initiatedAt(p.getInitiatedAt())
                .completedAt(p.getCompletedAt())
                .build();
    }
}
