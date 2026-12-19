package com.techStack.authSys.tour.repository;

import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.QuoteStatus;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EnquiryQuoteRepository extends JpaRepository<EnquiryQuote, UUID> {

    List<EnquiryQuote> findAllByEnquiryIdOrderByCreatedDateDesc(UUID enquiryId);

    Optional<EnquiryQuote> findByIdAndEnquiryId(UUID id, UUID enquiryId);

    List<EnquiryQuote> findAllByStatusAndValidUntilBefore(QuoteStatus status, LocalDate date);

    // ── Added: used by EnquiryQuoteService ──

    boolean existsByEnquiryIdAndStatus(UUID enquiryId, QuoteStatus status);

    List<EnquiryQuote> findAllByEnquiryIdAndStatus(UUID enquiryId, QuoteStatus status);

    /** Next value of the quote-number DB sequence (atomic, safe under concurrency). */
    @Query(value = "select nextval('quote_number_seq')", nativeQuery = true)
    long nextQuoteSequence();

    @Query("""
        select sum(q.totalPrice) from EnquiryQuote q
        where q.status in (
            com.techStack.authSys.tour.models.QuoteStatus.SENT,
            com.techStack.authSys.tour.models.QuoteStatus.ACCEPTED
        )
        and q.deleted = false
        and q.createdDate between :from and :to
        """)
    BigDecimal getOpenPipelineValue(@Param("from") Instant from, @Param("to") Instant to);


    /**
     * Locks an active quote while a payment attempt is created.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
    select q from EnquiryQuote q
    where q.id = :id
      and q.deleted = false
    """)
    Optional<EnquiryQuote> findByIdForUpdate(@Param("id") UUID id);

}