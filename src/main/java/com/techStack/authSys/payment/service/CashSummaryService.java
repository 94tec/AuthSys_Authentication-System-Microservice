package com.techStack.authSys.payment.service;

import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.payment.dto.response.CashSummaryResponse;
import com.techStack.authSys.payment.dto.response.CashSummaryResponse.CashPeriod;
import com.techStack.authSys.payment.dto.response.CashSummaryResponse.CurrencyAmount;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.payment.repository.PaymentSubmissionRepository;
import com.techStack.authSys.tour.models.TourEnquiryStatus;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Clock;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.temporal.TemporalAdjusters;
import java.util.Comparator;
import java.util.List;

/**
 * Cash position for the revenue dashboard.
 *
 * "Collected" is the amount staff verified against the real statement
 * (PaymentSubmission.verifiedAmount), grouped by the quote's currency and by
 * verification date. Periods follow the application Clock (Africa/Nairobi).
 */
@Service
@RequiredArgsConstructor
public class CashSummaryService {

    private final PaymentSubmissionRepository paymentSubmissionRepository;
    private final BookingRepository bookingRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    public Mono<CashSummaryResponse> getCashSummary() {
        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {
            ZoneId zone = clock.getZone();
            Instant now = clock.instant();
            LocalDate today = LocalDate.now(clock);

            Instant startOfToday = today.atStartOfDay(zone).toInstant();
            Instant startOfWeek = today.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY))
                    .atStartOfDay(zone).toInstant();
            Instant startOfMonth = today.withDayOfMonth(1).atStartOfDay(zone).toInstant();
            Instant startOfLastMonth = today.minusMonths(1).withDayOfMonth(1).atStartOfDay(zone).toInstant();

            List<CurrencyAmount> outstanding = bookingRepository.outstandingByCurrency().stream()
                    .map(o -> new CurrencyAmount(o.getCurrency(), o.getTotal(), o.getBookings()))
                    .sorted(Comparator.comparing(CurrencyAmount::currency))
                    .toList();

            return new CashSummaryResponse(
                    period(startOfToday, now),
                    period(startOfWeek, now),
                    period(startOfMonth, now),
                    period(startOfLastMonth, startOfMonth),
                    paymentSubmissionRepository.countByStatus(PaymentSubmissionStatus.PENDING_VERIFICATION),
                    enquiryRepository.countByStatusAndDeletedFalse(TourEnquiryStatus.ACCEPTED),
                    outstanding);
        })).subscribeOn(Schedulers.boundedElastic());
    }

    private CashPeriod period(Instant from, Instant to) {
        List<CurrencyAmount> collected = paymentSubmissionRepository.sumVerifiedByCurrency(from, to).stream()
                .map(r -> new CurrencyAmount(r.getCurrency().name(), r.getTotal(), r.getPayments()))
                .sorted(Comparator.comparing(CurrencyAmount::currency))
                .toList();
        return new CashPeriod(collected);
    }
}