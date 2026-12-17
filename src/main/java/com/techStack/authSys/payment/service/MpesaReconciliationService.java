package com.techStack.authSys.payment.service;

import com.techStack.authSys.payment.models.Payment;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.service.MpesaSettlementService.Outcome;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;

/**
 * Asks Daraja what really happened to a payment and applies the authoritative answer.
 *
 * A callback never settles money by itself: it only says WHICH payment to check. The decision comes
 * from Safaricom's own STK Query response, fetched over our authenticated connection, so a forged
 * callback cannot confirm a payment that did not happen.
 *
 * Callers: the callback inbox processor (with the callback's untrusted facts as a hint) and the
 * scheduled sweep in scheduler/MpesaReconciliationJob (hint = null). This class has NO @Scheduled
 * method of its own; scheduling lives in the job so a payment is never checked by two schedulers.
 *
 * Note: STK Query returns the result code but not the receipt number, so a payment recovered
 * without a callback is settled with a null receipt; staff can add it from the M-Pesa statement.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaReconciliationService {

    private static final Duration NO_CHECKOUT_REVIEW_AFTER = Duration.ofMinutes(10);
    private static final Duration UNRESOLVED_REVIEW_AFTER = Duration.ofHours(2);

    private record Snapshot(PaymentStatus status, String checkoutRequestId, OffsetDateTime initiatedAt) {}

    private final MpesaService mpesaService;
    private final MpesaSettlementService settlement;
    private final PaymentRepository paymentRepository;

    /** Sweep entry point: no callback facts available. */
    public Mono<Outcome> reconcile(UUID paymentId) {
        return reconcile(paymentId, null);
    }

    /** hint is null for a sweep, or the UNTRUSTED facts from a stored callback. */
    public Mono<Outcome> reconcile(UUID paymentId, MpesaCallbackFacts hint) {
        return blocking(() -> paymentRepository.findById(paymentId)
                .map(p -> new Snapshot(p.getStatus(), p.getCheckoutRequestId(), p.getInitiatedAt())))
                .flatMap(found -> found
                        .map(snapshot -> check(paymentId, snapshot, hint))
                        .orElseGet(() -> Mono.just(Outcome.ALREADY_FINAL)));
    }

    private Mono<Outcome> check(UUID paymentId, Snapshot snapshot, MpesaCallbackFacts hint) {
        if (snapshot.status() != PaymentStatus.PENDING) {
            return Mono.just(Outcome.ALREADY_FINAL);
        }

        if (snapshot.checkoutRequestId() == null) {
            // We never learned Safaricom's request id, so there is nothing to query.
            return blocking(() -> {
                if (age(snapshot).compareTo(NO_CHECKOUT_REVIEW_AFTER) > 0) {
                    settlement.flagForReview(paymentId,
                            "STK request may have reached Safaricom but no request id was stored. "
                                    + "Check the M-Pesa statement for this phone number and amount.");
                    return Outcome.REVIEW;
                }
                return Outcome.STILL_PENDING;
            });
        }

        return mpesaService.queryStkStatus(snapshot.checkoutRequestId())
                .flatMap(response -> blocking(() -> interpret(paymentId, snapshot, response, hint)))
                // "Still being processed" comes back as an HTTP error; network errors land here too.
                // Neither is a final answer, so ask again later. Settlement is idempotent.
                .onErrorResume(e -> {
                    log.warn("M-Pesa status check inconclusive for payment {}: {}", paymentId, e.toString());
                    return blocking(() -> stillPending(paymentId, snapshot));
                });
    }

    private Outcome interpret(UUID paymentId, Snapshot snapshot, Map<String, Object> response,
                              MpesaCallbackFacts hint) {
        String code = Objects.toString(response.get("ResultCode"), null);
        String description = Objects.toString(response.get("ResultDesc"), "");
        String evidence = response.toString();

        int resultCode;
        try {
            resultCode = Integer.parseInt(code == null ? "" : code.trim());
        } catch (NumberFormatException e) {
            return stillPending(paymentId, snapshot);
        }

        // 1001: the subscriber is busy, the transaction is still in progress.
        if (resultCode == 1001) {
            return stillPending(paymentId, snapshot);
        }

        if (resultCode == 0) {
            return settlement.applySuccess(paymentId,
                    hint != null ? hint.receipt() : null,
                    hint != null ? hint.amount() : null,
                    hint != null ? hint.phone() : null,
                    evidence);
        }
        return settlement.applyFailure(paymentId, resultCode, description, evidence);
    }

    private Outcome stillPending(UUID paymentId, Snapshot snapshot) {
        settlement.touch(paymentId);
        if (age(snapshot).compareTo(UNRESOLVED_REVIEW_AFTER) > 0) {
            settlement.flagForReview(paymentId, "Safaricom gave no final answer after "
                    + UNRESOLVED_REVIEW_AFTER.toHours() + " hours. Check the M-Pesa statement.");
            return Outcome.REVIEW;
        }
        return Outcome.STILL_PENDING;
    }

    private static Duration age(Snapshot snapshot) {
        return Duration.between(snapshot.initiatedAt(), OffsetDateTime.now());
    }

    /** All JPA work runs off the event loop. */
    private static <T> Mono<T> blocking(Callable<T> work) {
        return Mono.fromCallable(work).subscribeOn(Schedulers.boundedElastic());
    }
}