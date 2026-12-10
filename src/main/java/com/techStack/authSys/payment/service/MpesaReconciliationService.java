package com.techStack.authSys.payment.service;

import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.service.MpesaSettlementService.Outcome;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Asks Daraja what really happened to a payment and applies the authoritative answer.
 *
 * A callback never settles money by itself: it only tells us WHICH payment to check.
 * The decision comes from Safaricom's own STK Query response, fetched over our authenticated
 * connection, so a forged callback cannot confirm a payment that did not happen.
 *
 * Note: STK Query returns the result code but not the receipt number, so a payment recovered
 * without a callback is settled with a null receipt (booking reference = CheckoutRequestID);
 * staff can add the receipt from the M-Pesa statement.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaReconciliationService {

    private record Snapshot(PaymentStatus status, String checkoutRequestId) {}

    private final MpesaService mpesaService;
    private final MpesaSettlementService settlement;
    private final PaymentRepository paymentRepository;

    /** hint may be null (job-driven sweep) or the untrusted facts from a stored callback. */
    public Mono<Outcome> reconcile(UUID paymentId, MpesaCallbackFacts hint) {
        return Mono.fromCallable(() -> paymentRepository.findById(paymentId)
                        .map(p -> new Snapshot(p.getStatus(), p.getCheckoutRequestId()))
                        .orElseThrow(() -> new IllegalStateException("Payment not found: " + paymentId)))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(s -> {
                    if (s.status() == PaymentStatus.SUCCESS || s.status() == PaymentStatus.REFUNDED
                            || s.status() == PaymentStatus.REQUIRES_REVIEW) {
                        return Mono.just(Outcome.ALREADY_FINAL);
                    }
                    if (s.checkoutRequestId() == null) {
                        return Mono.just(Outcome.STILL_PENDING); // nothing to query yet
                    }
                    return mpesaService.queryStkStatus(s.checkoutRequestId())
                            .flatMap(resp -> Mono.fromCallable(() -> interpret(paymentId, resp, hint))
                                    .subscribeOn(Schedulers.boundedElastic()))
                            .onErrorResume(e -> {
                                // Includes Daraja's "transaction is being processed" (HTTP 500): not final.
                                log.warn("STK query inconclusive. paymentId={} reason={}", paymentId, e.getMessage());
                                return Mono.fromCallable(() -> {
                                    settlement.touch(paymentId);
                                    return Outcome.STILL_PENDING;
                                }).subscribeOn(Schedulers.boundedElastic());
                            });
                });
    }

    private Outcome interpret(UUID paymentId, Map<String, Object> resp, MpesaCallbackFacts hint) {
        String code = Objects.toString(resp.get("ResultCode"), null);
        String desc = Objects.toString(resp.get("ResultDesc"), "");
        String evidence = resp.toString();

        int resultCode;
        try {
            resultCode = Integer.parseInt(code == null ? "" : code.trim());
        } catch (NumberFormatException e) {
            settlement.touch(paymentId);
            return Outcome.STILL_PENDING;
        }

        if (resultCode == 0) {
            return settlement.applySuccess(paymentId,
                    hint != null ? hint.receipt() : null,
                    hint != null ? hint.amount() : null,
                    hint != null ? hint.phone() : null,
                    evidence);
        }
        return settlement.applyFailure(paymentId, resultCode, desc, evidence);
    }
}