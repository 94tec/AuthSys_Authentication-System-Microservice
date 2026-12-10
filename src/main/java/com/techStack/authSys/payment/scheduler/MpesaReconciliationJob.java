package com.techStack.authSys.payment.scheduler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techStack.authSys.payment.models.MpesaCallbackInbox;
import com.techStack.authSys.payment.models.Payment;
import com.techStack.authSys.payment.models.PaymentStatus;
import com.techStack.authSys.payment.repository.MpesaCallbackInboxRepository;
import com.techStack.authSys.payment.repository.PaymentRepository;
import com.techStack.authSys.payment.service.MpesaCallbackFacts;
import com.techStack.authSys.payment.service.MpesaReconciliationService;
import com.techStack.authSys.payment.service.MpesaSettlementService;
import com.techStack.authSys.payment.service.MpesaSettlementService.Outcome;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;

/**
 * Every minute: (1) work through stored callbacks, (2) re-check payments still PENDING.
 * Single-instance job; settlement itself is row-locked, so an accidental second instance cannot double-apply.
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaReconciliationJob {

    private static final int MAX_UNMATCHED_ATTEMPTS = 5;
    private static final int MAX_INBOX_ATTEMPTS = 10;
    private static final int GIVE_UP_NO_CHECKOUT_MINUTES = 5;
    private static final int GIVE_UP_UNRESOLVED_MINUTES = 30;
    private static final int RECHECK_AFTER_MINUTES = 2;
    private static final Duration CALL_TIMEOUT = Duration.ofSeconds(45);

    private final MpesaCallbackInboxRepository inboxRepository;
    private final PaymentRepository paymentRepository;
    private final MpesaSettlementService settlement;
    private final MpesaReconciliationService reconciliation;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    @Scheduled(fixedDelay = 60_000, initialDelay = 30_000)
    public void run() {
        drainInbox();
        sweepPending();
    }

    // ── 1. stored callbacks ──────────────────────────────────────────────────

    private void drainInbox() {
        for (MpesaCallbackInbox row : inboxRepository
                .findTop50ByStatusOrderByReceivedAtAsc(MpesaCallbackInbox.Status.RECEIVED)) {
            try {
                handle(row);
            } catch (Exception e) {
                log.error("Inbox row {} failed", row.getId(), e);
                bump(row, "Error: " + e.getMessage(), MAX_INBOX_ATTEMPTS);
            }
        }
    }

    private void handle(MpesaCallbackInbox row) {
        MpesaCallbackFacts facts = MpesaCallbackFacts.parse(objectMapper, row.getPayload());
        if (facts == null || facts.checkoutRequestId() == null) {
            close(row, MpesaCallbackInbox.Status.IGNORED, "Not a recognisable STK callback");
            return;
        }

        Payment payment = paymentRepository.findByCheckoutRequestId(facts.checkoutRequestId()).orElse(null);
        if (payment == null) {
            // The CheckoutRequestID may simply not be saved yet; retry a few times, then escalate.
            bump(row, "No payment matches CheckoutRequestID yet", MAX_UNMATCHED_ATTEMPTS);
            return;
        }

        if (facts.merchantRequestId() != null && payment.getMerchantRequestId() != null
                && !facts.merchantRequestId().equals(payment.getMerchantRequestId())) {
            log.error("M-Pesa callback MerchantRequestID mismatch. paymentId={}", payment.getId());
            close(row, MpesaCallbackInbox.Status.REVIEW, "MerchantRequestID mismatch");
            return;
        }

        Outcome outcome = reconciliation.reconcile(payment.getId(), facts).block(CALL_TIMEOUT);
        if (outcome == null || outcome == Outcome.STILL_PENDING) {
            bump(row, "Daraja has not confirmed an outcome yet", MAX_INBOX_ATTEMPTS);
            return;
        }
        close(row, MpesaCallbackInbox.Status.PROCESSED, null);
    }

    // ── 2. payments still waiting ────────────────────────────────────────────

    private void sweepPending() {
        OffsetDateTime now = OffsetDateTime.now(clock);
        for (Payment p : paymentRepository.findTop50ByStatusAndInitiatedAtBeforeOrderByInitiatedAtAsc(
                PaymentStatus.PENDING, now.minusMinutes(RECHECK_AFTER_MINUTES))) {
            try {
                if (p.getCheckoutRequestId() == null) {
                    // We never learned whether Safaricom accepted the request, and without an ID Daraja cannot be queried.
                    if (p.getInitiatedAt().isBefore(now.minusMinutes(GIVE_UP_NO_CHECKOUT_MINUTES))) {
                        settlement.flagForReview(p.getId(), "No CheckoutRequestID was recorded, so Daraja cannot be "
                                + "queried. Check the M-Pesa statement for KES " + p.getAmount().toPlainString()
                                + " from " + mask(p.getPhoneNumber()));
                    }
                    continue;
                }
                Outcome outcome = reconciliation.reconcile(p.getId(), null).block(CALL_TIMEOUT);
                if (outcome == Outcome.STILL_PENDING
                        && p.getInitiatedAt().isBefore(now.minusMinutes(GIVE_UP_UNRESOLVED_MINUTES))) {
                    settlement.flagForReview(p.getId(), "Still unresolved with Daraja after "
                            + GIVE_UP_UNRESOLVED_MINUTES + " minutes");
                }
            } catch (Exception e) {
                log.error("Reconciliation failed for payment {}", p.getId(), e);
            }
        }
    }

    // ── inbox bookkeeping ────────────────────────────────────────────────────

    private void bump(MpesaCallbackInbox row, String message, int maxAttempts) {
        row.setAttempts(row.getAttempts() + 1);
        row.setLastError(truncate(message));
        if (row.getAttempts() >= maxAttempts) {
            row.setStatus(MpesaCallbackInbox.Status.REVIEW);
            row.setProcessedAt(OffsetDateTime.now(clock));
            log.error("M-PESA CALLBACK NEEDS REVIEW. inboxId={} checkoutRequestId={} reason={}",
                    row.getId(), row.getCheckoutRequestId(), message);
        }
        inboxRepository.save(row);
    }

    private void close(MpesaCallbackInbox row, MpesaCallbackInbox.Status status, String message) {
        row.setStatus(status);
        row.setLastError(truncate(message));
        row.setProcessedAt(OffsetDateTime.now(clock));
        inboxRepository.save(row);
    }

    private static String truncate(String s) {
        return s == null || s.length() <= 500 ? s : s.substring(0, 500);
    }

    private static String mask(String phone) {
        return phone == null || phone.length() < 8
                ? "unknown number"
                : phone.substring(0, 5) + "****" + phone.substring(phone.length() - 3);
    }
}
