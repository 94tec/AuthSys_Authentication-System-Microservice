package com.techStack.authSys.tour.models;

import com.techStack.authSys.common.models.BaseEntity;
import jakarta.persistence.*;
import lombok.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(
        name = "enquiry_quotes",
        indexes = {
                @Index(name = "idx_quote_enquiry", columnList = "enquiry_id"),
                @Index(name = "idx_quote_status_valid", columnList = "status, valid_until")
        }
)
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EnquiryQuote extends BaseEntity {

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "enquiry_id", nullable = false)
    private TourEnquiry enquiry;

    /**
     * Human-readable reference customers quote when paying (e.g. DMC-Q-2026-01001).
     * Generated from quote_number_seq at creation; the UUID id stays the real key.
     */
    @Column(name = "quote_number", nullable = false, unique = true, updatable = false, length = 24)
    private String quoteNumber;

    /** Admin who drafted the quote. Stored explicitly: @CreatedBy is unreliable on boundedElastic threads. */
    @Column(name = "created_by_admin_id", updatable = false, length = 128)
    private String createdByAdminId;

    /** Admin who sent it to the customer. */
    @Column(name = "sent_by_admin_id", length = 128)
    private String sentByAdminId;

    @Column(name = "adult_count", nullable = false)
    @Builder.Default
    private Integer adultCount = 0;

    @Column(name = "child_count", nullable = false)
    @Builder.Default
    private Integer childCount = 0;

    @Column(name = "price_per_adult", nullable = false, precision = 12, scale = 2)
    private BigDecimal pricePerAdult;

    @Column(name = "price_per_child", precision = 12, scale = 2)
    private BigDecimal pricePerChild;

    @Column(name = "total_price", nullable = false, precision = 12, scale = 2)
    private BigDecimal totalPrice;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 3)
    private TourCurrency currency;

    @Column(name = "valid_until", nullable = false)
    private LocalDate validUntil;

    @Column(length = 2000)
    private String inclusionsNote;

    @Column(length = 1000)
    private String internalNote;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    @Builder.Default
    private QuoteStatus status = QuoteStatus.DRAFT;

    @Column(name = "sent_at")
    private Instant sentAt;

    @Column(name = "responded_at")
    private Instant respondedAt;
}