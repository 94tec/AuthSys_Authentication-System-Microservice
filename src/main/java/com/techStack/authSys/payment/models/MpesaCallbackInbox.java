package com.techStack.authSys.payment.models;

import jakarta.persistence.*;
import lombok.*;

import java.time.OffsetDateTime;
import java.util.UUID;

/**
 * Every callback Safaricom posts is stored here BEFORE we acknowledge it, so a database or
 * processing failure can never silently lose a payment event. The reconciliation job
 * processes RECEIVED rows. Deliberately a plain entity (not BaseEntity): an append-mostly log.
 */
@Entity
@Table(
        name = "mpesa_callback_inbox",
        indexes = {
                @Index(name = "idx_inbox_status_received", columnList = "status, received_at"),
                @Index(name = "idx_inbox_checkout", columnList = "checkout_request_id")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class MpesaCallbackInbox {

    public enum Status { RECEIVED, PROCESSED, IGNORED, REVIEW }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "received_at", nullable = false, updatable = false)
    @Builder.Default
    private OffsetDateTime receivedAt = OffsetDateTime.now();

    @Column(name = "checkout_request_id", length = 100)
    private String checkoutRequestId;

    @Column(name = "payload", nullable = false, columnDefinition = "TEXT", updatable = false)
    private String payload;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    @Builder.Default
    private Status status = Status.RECEIVED;

    @Column(name = "attempts", nullable = false)
    @Builder.Default
    private int attempts = 0;

    @Column(name = "last_error", length = 500)
    private String lastError;

    @Column(name = "processed_at")
    private OffsetDateTime processedAt;
}