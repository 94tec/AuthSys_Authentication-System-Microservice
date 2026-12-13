package com.techStack.authSys.payment.repository;

import com.techStack.authSys.payment.models.PaymentChannel;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.tour.models.TourCurrency;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface PaymentSubmissionRepository extends JpaRepository<PaymentSubmission, UUID> {

    boolean existsByQuoteIdAndStatus(UUID quoteId, PaymentSubmissionStatus status);

    /** True if this transaction code was already claimed (any status except REJECTED). Codes are stored upper-case. */
    boolean existsByChannelAndReferenceCodeAndStatusNot(
            PaymentChannel channel, String referenceCode, PaymentSubmissionStatus status);

    @Query(value = """
        select p from PaymentSubmission p
        join fetch p.quote q
        join fetch q.enquiry e
        join fetch e.tour t
        where p.status = :status
        order by p.createdDate asc
        """,
            countQuery = "select count(p) from PaymentSubmission p where p.status = :status")
    Page<PaymentSubmission> findAllByStatus(@Param("status") PaymentSubmissionStatus status, Pageable pageable);

    /** VERIFIED payments whose enquiry has no booking yet, i.e. an admin still has to create it. */
    @Query(value = """
        select p from PaymentSubmission p
        join fetch p.quote q
        join fetch q.enquiry e
        join fetch e.tour t
        where p.status = com.techStack.authSys.payment.models.PaymentSubmissionStatus.VERIFIED
          and e.bookingReference is null
        order by p.verifiedAt asc
        """,
            countQuery = """
        select count(p) from PaymentSubmission p
        where p.status = com.techStack.authSys.payment.models.PaymentSubmissionStatus.VERIFIED
          and p.quote.enquiry.bookingReference is null
        """)
    Page<PaymentSubmission> findVerifiedAwaitingBooking(Pageable pageable);

    @Query("""
        select p from PaymentSubmission p
        join fetch p.quote q
        join fetch q.enquiry e
        join fetch e.tour t
        where e.id = :enquiryId
        order by p.createdDate desc
        """)
    List<PaymentSubmission> findAllByEnquiryId(@Param("enquiryId") UUID enquiryId);

    @Query("""
        select p from PaymentSubmission p
        join fetch p.quote q
        join fetch q.enquiry e
        join fetch e.tour t
        where p.id = :id
        """)
    Optional<PaymentSubmission> findByIdWithQuote(@Param("id") UUID id);

    /** All verified money for a quote, whether or not it has been applied to a booking yet. */
    @Query("""
        select coalesce(sum(s.verifiedAmount), 0) from PaymentSubmission s
        where s.quote.id = :quoteId and s.status = :status
        """)
    BigDecimal sumVerifiedForQuote(@Param("quoteId") UUID quoteId,
                                   @Param("status") PaymentSubmissionStatus status);

    /** Verified payments for a quote that are not yet linked to a booking (used when the booking is created). */
    @Query("""
        select s from PaymentSubmission s
        where s.quote.id = :quoteId
          and s.status = com.techStack.authSys.payment.models.PaymentSubmissionStatus.VERIFIED
          and s.relatedBookingId is null
        order by s.verifiedAt asc
        """)
    List<PaymentSubmission> findVerifiedUnlinkedByQuoteId(@Param("quoteId") UUID quoteId);

    interface RevenueByCurrency { TourCurrency getCurrency(); BigDecimal getTotal(); long getPayments(); }

    interface VerifiedByCurrency {
        TourCurrency getCurrency();
        BigDecimal getTotal();
        long getPayments();
    }

    @Query("""
    select s.quote.currency as currency,
           coalesce(sum(s.verifiedAmount), 0) as total,
           count(s) as payments
    from PaymentSubmission s
    where s.status = com.techStack.authSys.payment.models.PaymentSubmissionStatus.VERIFIED
      and s.verifiedAt between :from and :to
    group by s.quote.currency
    """)
    List<VerifiedByCurrency> sumVerifiedByCurrency(@Param("from") Instant from,
                                                   @Param("to") Instant to);

    long countByStatus(PaymentSubmissionStatus status);
}