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
import com.techStack.authSys.payment.repository.PaymentRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Customer-facing M-Pesa payments: initiation, status polling, history, stats.
 *
 * Settlement (the only code that marks a payment SUCCESS and updates the booking) lives in
 * MpesaSettlementService and is driven by MpesaReconciliationService after Daraja confirms.
 *
 * Rules: the customer enters any whole-KES amount up to the booking's outstanding balance
 * (re-checked under a row lock); one pending attempt per booking; the Daraja HTTP call is
 * never made inside a database transaction; a timeout is NOT treated as a failure.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class PaymentService {

    private record PaymentAttempt(UUID paymentId, UUID bookingId, BigDecimal amount) {}

    private final PaymentRepository paymentRepository;
    private final BookingRepository bookingRepository;
    private final MpesaService mpesaService;
    private final MpesaSettlementService settlement;
    private final TransactionTemplate transactionTemplate;

    // ── Initiate ─────────────────────────────────────────────────────────────

    public Mono<StkPushResponse> initiateMpesaPayment(StkPushRequest req, String customerId) {
        return Mono.fromCallable(() -> transactionTemplate.execute(tx -> createAttempt(req, customerId)))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(attempt -> mpesaService
                        .initiateStkPush(req.phoneNumber(), attempt.amount(),
                                "BK-" + attempt.bookingId().toString().substring(0, 8).toUpperCase(),
                                req.description())
                        .flatMap(response -> onDarajaResponse(attempt, response))
                        .onErrorResume(CustomException.class, Mono::error)
                        .onErrorResume(WebClientResponseException.class, e ->
                                e.getStatusCode().is4xxClientError() ? rejected(attempt, e) : ambiguous(attempt, e))
                        .onErrorResume(e -> ambiguous(attempt, e)));
    }

    /** One short transaction: lock the booking, validate everything, persist the PENDING attempt. */
    private PaymentAttempt createAttempt(StkPushRequest req, String customerId) {
        Booking booking = bookingRepository.findByIdAndDeletedFalseForUpdate(req.bookingId())
                .orElseThrow(() -> new ResourceNotFoundException(
                        HttpStatus.NOT_FOUND, "Booking not found: " + req.bookingId()));

        // 404, not 403: customers must not be able to probe other people's booking ids.
        if (!booking.getCustomerId().equals(customerId)) {
            throw new ResourceNotFoundException(HttpStatus.NOT_FOUND, "Booking not found: " + req.bookingId());
        }
        if (booking.getStatus() != BookingStatus.PENDING_PAYMENT && booking.getStatus() != BookingStatus.CONFIRMED) {
            throw new CustomException(HttpStatus.CONFLICT,
                    "This booking cannot receive payments. Current status: " + booking.getStatus());
        }
        if (booking.getBalanceAmount() == null || booking.getBalanceAmount().signum() <= 0) {
            throw new CustomException(HttpStatus.CONFLICT, "This booking is already fully paid.");
        }

        BigDecimal amount = req.amount();
        if (amount == null || amount.signum() <= 0) {
            throw new CustomException(HttpStatus.BAD_REQUEST, "Payment amount must be greater than zero.");
        }
        if (amount.stripTrailingZeros().scale() > 0) {
            throw new CustomException(HttpStatus.BAD_REQUEST, "M-Pesa payments must be whole Kenyan shillings.");
        }
        if (amount.compareTo(booking.getBalanceAmount()) > 0) {
            throw new CustomException(HttpStatus.BAD_REQUEST, "Payment exceeds the outstanding balance of "
                    + booking.getCurrency() + " " + booking.getBalanceAmount().toPlainString());
        }

        // Safe because the booking row is locked: a second request waits here, then sees this attempt.
        if (paymentRepository.existsByBookingIdAndStatus(booking.getId(), PaymentStatus.PENDING)) {
            throw new CustomException(HttpStatus.CONFLICT,
                    "A payment is already awaiting confirmation. Please complete it or wait a few minutes.");
        }

        Payment payment = paymentRepository.saveAndFlush(Payment.builder()
                .booking(booking)
                .customerId(customerId)
                .amount(amount)
                .currency(booking.getCurrency())
                .method(PaymentMethod.MPESA)
                .status(PaymentStatus.PENDING)
                .phoneNumber(req.phoneNumber())
                .build());

        return new PaymentAttempt(payment.getId(), booking.getId(), payment.getAmount());
    }

    private Mono<StkPushResponse> onDarajaResponse(PaymentAttempt attempt, Map<String, Object> response) {
        String code = Objects.toString(response.get("ResponseCode"), null);

        if (!"0".equals(code)) {
            String desc = Objects.toString(
                    response.getOrDefault("errorMessage", response.get("ResponseDescription")),
                    "Safaricom rejected the STK request.");
            log.error("STK push rejected. paymentId={} response={}", attempt.paymentId(), response);
            return Mono.fromCallable(() ->
                            settlement.applyFailure(attempt.paymentId(), -1, desc, response.toString()))
                    .subscribeOn(Schedulers.boundedElastic())
                    .then(Mono.<StkPushResponse>error(new CustomException(
                            HttpStatus.BAD_GATEWAY, "M-Pesa initiation failed: " + desc)));
        }

        String checkoutId = Objects.toString(response.get("CheckoutRequestID"), null);
        String merchantId = Objects.toString(response.get("MerchantRequestID"), null);
        if (checkoutId == null || merchantId == null) {
            // Left PENDING on purpose: the reconciliation job escalates it to review.
            log.error("Incomplete STK response. paymentId={}", attempt.paymentId());
            return Mono.error(new CustomException(HttpStatus.BAD_GATEWAY,
                    "We could not confirm your request with Safaricom. Please check your payment status before trying again."));
        }

        return Mono.fromCallable(() -> transactionTemplate.execute(tx -> {
                    Payment p = paymentRepository.findById(attempt.paymentId()).orElseThrow();
                    p.setCheckoutRequestId(checkoutId);
                    p.setMerchantRequestId(merchantId);
                    paymentRepository.save(p);
                    log.info("STK push sent. paymentId={} checkoutRequestId={}", p.getId(), checkoutId);
                    return StkPushResponse.builder()
                            .paymentId(p.getId())
                            .checkoutRequestId(checkoutId)
                            .phoneNumber(p.getPhoneNumber())
                            .amount(p.getAmount())
                            .status(p.getStatus().name())
                            .message("Check your phone and enter your M-Pesa PIN to complete payment.")
                            .build();
                }))
                .subscribeOn(Schedulers.boundedElastic());
    }

    /** Daraja answered with a 4xx: the request was definitely not accepted, so the attempt is closed. */
    private Mono<StkPushResponse> rejected(PaymentAttempt attempt, WebClientResponseException e) {
        log.error("Daraja rejected STK request. paymentId={} status={} body={}",
                attempt.paymentId(), e.getStatusCode(), e.getResponseBodyAsString());
        return Mono.fromCallable(() -> settlement.applyFailure(attempt.paymentId(), -1,
                        "Safaricom rejected the request (HTTP " + e.getStatusCode().value() + ")",
                        e.getResponseBodyAsString()))
                .subscribeOn(Schedulers.boundedElastic())
                .then(Mono.<StkPushResponse>error(new CustomException(HttpStatus.BAD_GATEWAY,
                        "M-Pesa could not start this payment. Please check the phone number and try again.")));
    }

    /** Timeout / 5xx / network error: Safaricom may have received the request, so do NOT mark it failed. */
    private Mono<StkPushResponse> ambiguous(PaymentAttempt attempt, Throwable e) {
        log.error("Ambiguous M-Pesa initiation outcome. paymentId={}", attempt.paymentId(), e);
        return Mono.error(new CustomException(HttpStatus.BAD_GATEWAY,
                "We could not confirm whether Safaricom received your request. "
                        + "Please check your payment status before trying again."));
    }

    // ── Status polling ───────────────────────────────────────────────────────

    public Mono<PaymentStatusResponse> getPaymentStatus(UUID paymentId, String customerId) {
        return Mono.fromCallable(() -> {
            Payment payment = paymentRepository.findById(paymentId)
                    .filter(p -> p.getCustomerId().equals(customerId))
                    .orElseThrow(() -> new ResourceNotFoundException(
                            HttpStatus.NOT_FOUND, "Payment not found: " + paymentId));

            String message = switch (payment.getStatus()) {
                case PENDING -> "Waiting for your M-Pesa confirmation...";
                case SUCCESS -> "Payment received. Thank you!";
                case FAILED -> "The payment did not go through. You can try again.";
                case CANCELLED -> "You cancelled the payment. You can try again.";
                case EXPIRED -> "The payment prompt timed out. You can try again.";
                case REQUIRES_REVIEW -> "We are confirming this payment with M-Pesa. If you were charged you do not "
                        + "need to pay again; our team will update your booking.";
                case REFUNDED -> "This payment has been refunded.";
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

    // ── Reads ────────────────────────────────────────────────────────────────

    public Flux<PaymentResponse> getPaymentsByBooking(UUID bookingId) {
        return Mono.fromCallable(() -> paymentRepository.findByBookingIdOrderByInitiatedAtDesc(bookingId)
                        .stream().map(this::toResponse).toList())
                .subscribeOn(Schedulers.boundedElastic())
                .flatMapMany(Flux::fromIterable);
    }

    public Flux<PaymentResponse> getMyPayments(String customerId) {
        return Mono.fromCallable(() -> paymentRepository.findByCustomerIdOrderByInitiatedAtDesc(customerId)
                        .stream().map(this::toResponse).toList())
                .subscribeOn(Schedulers.boundedElastic())
                .flatMapMany(Flux::fromIterable);
    }

    // ── Stats ────────────────────────────────────────────────────────────────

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
                log.warn("{} M-Pesa payment(s) are waiting for staff review", review);
            }

            return PaymentStatsResponse.builder()
                    .pending(pending)
                    .successful(successful)
                    .failed(failed)
                    .cancelled(cancelled)
                    .refunded(refunded)
                    .totalRevenue(paymentRepository.sumSuccessfulAmount())
                    .totalAttempts(pending + successful + failed + cancelled + refunded + expired + review)
                    .build();
        }).subscribeOn(Schedulers.boundedElastic());
    }

    // ── Refund (record only) ─────────────────────────────────────────────────

    /**
     * RECORDS that a booking's M-Pesa payments were refunded. It does not move money: call it only after
     * the refund has actually been paid out (manual M-Pesa reversal or bank transfer).
     */
    public Mono<PaymentResponse> processRefund(UUID bookingId) {
        return Mono.fromCallable(() -> transactionTemplate.execute(tx -> {
            List<Payment> paid = paymentRepository.findAllByBookingIdAndStatus(bookingId, PaymentStatus.SUCCESS);
            if (paid.isEmpty()) {
                throw new ResourceNotFoundException(HttpStatus.NOT_FOUND,
                        "No successful payment found for booking: " + bookingId);
            }
            paid.forEach(p -> {
                p.markRefunded();
                paymentRepository.save(p);
            });
            log.info("Recorded refund of {} payment(s) for booking {}", paid.size(), bookingId);
            return toResponse(paid.get(paid.size() - 1));
        })).subscribeOn(Schedulers.boundedElastic());
    }

    // ── Mapping ──────────────────────────────────────────────────────────────

    private PaymentResponse toResponse(Payment p) {
        return PaymentResponse.builder()
                .id(p.getId())
                .bookingId(p.getBooking().getId())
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