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

    private record QueryResult(
            Map<String, Object> response,
            Throwable error
    ) {}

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
                .map(response -> new QueryResult(response, null))
                .onErrorResume(error -> {
                    log.warn(
                            "Daraja STK Query failed for payment {}: {}",
                            paymentId,
                            error.toString()
                    );

                    return Mono.just(new QueryResult(null, error));
                })
                .flatMap(result -> blocking(() -> {
                    if (result.error() != null) {
                        return stillPending(paymentId, snapshot);
                    }

                    return interpret(
                            paymentId,
                            snapshot,
                            result.response(),
                            hint
                    );
                }));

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
            return settlement.applySuccess(
                    paymentId,
                    hint != null ? hint.receipt() : null,
                    hint != null ? hint.amount() : null,
                    hint != null ? hint.phone() : null,
                    evidence
            );
        }

        // Safaricom reports the transaction is still processing.
        if (resultCode == 1001) {
            return stillPending(paymentId, snapshot);
        }

        // Only explicitly recognized terminal failures are finalized.
        // Expand this set using the Daraja result codes supported by
        // your integration and verified against its documentation.
        if (isKnownFinalFailure(resultCode)) {
            return settlement.applyFailure(
                    paymentId,
                    resultCode,
                    description,
                    evidence
            );
        }

        // Unknown result codes are not safe to classify as failures.
        log.warn(
                "Unrecognized M-Pesa STK Query result. paymentId={} code={} description={}",
                paymentId,
                resultCode,
                description
        );

        return stillPending(paymentId, snapshot);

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
        if (snapshot.initiatedAt() == null) {
            return Duration.ZERO;
        }

        Duration duration = Duration.between(
                snapshot.initiatedAt(),
                OffsetDateTime.now()
        );

        return duration.isNegative() ? Duration.ZERO : duration;
    }

    /** All JPA work runs off the event loop. */
    private static <T> Mono<T> blocking(Callable<T> work) {
        return Mono.fromCallable(work).subscribeOn(Schedulers.boundedElastic());
    }

    private static boolean isKnownFinalFailure(int resultCode) {
        return switch (resultCode) {
            case 1,       // Insufficient funds
                 1032,    // Customer cancelled
                 1037,    // STK request timed out
                 2001     // Incorrect initiator security credential
                    -> true;
            default -> false;
        };
    }

}