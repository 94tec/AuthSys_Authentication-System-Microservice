package com.techStack.authSys.tour.services;

import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.tour.dto.response.RevenueDashboardResponse;
import com.techStack.authSys.tour.dto.response.RevenueSummary;
import com.techStack.authSys.tour.repository.EnquiryQuoteRepository;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.temporal.TemporalAdjusters;

/**
 * Revenue dashboard.
 *
 * Day, week and month boundaries use the application Clock (Africa/Nairobi), so
 * "today" matches the business day rather than UTC.
 *
 * Known limit: the queries sum amounts without separating currencies, so a mix of
 * KES and USD bookings or quotes is added together. Until the repository queries
 * group by currency, only trust these figures if you quote in one currency.
 * "Actual" revenue counts COMPLETED bookings at full price, not money received.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RevenueDashboardService {

    private final BookingRepository bookingRepository;
    private final EnquiryQuoteRepository enquiryQuoteRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    public Mono<RevenueDashboardResponse> getRevenueDashboard() {
        // @Transactional on a method returning Mono does nothing: the work runs later on
        // another thread. TransactionTemplate wraps the actual database reads.
        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {
            ZoneId zone = clock.getZone();
            Instant now = clock.instant();
            LocalDate today = LocalDate.now(clock);

            Instant startOfToday = today.atStartOfDay(zone).toInstant();
            Instant startOfWeek = today.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY))
                    .atStartOfDay(zone).toInstant();
            Instant startOfMonth = today.withDayOfMonth(1).atStartOfDay(zone).toInstant();
            Instant startOfLastMonth = today.minusMonths(1).withDayOfMonth(1).atStartOfDay(zone).toInstant();

            RevenueSummary todaySummary = summaryFor(startOfToday, now);
            RevenueSummary weekSummary = summaryFor(startOfWeek, now);
            RevenueSummary monthSummary = summaryFor(startOfMonth, now);
            RevenueSummary lastMonthSummary = summaryFor(startOfLastMonth, startOfMonth);

            double momChange = percentChange(
                    lastMonthSummary.actualRevenue(),
                    monthSummary.actualRevenue());

            return new RevenueDashboardResponse(
                    todaySummary, weekSummary, monthSummary, lastMonthSummary, momChange);
        })).subscribeOn(Schedulers.boundedElastic());
    }

    private RevenueSummary summaryFor(Instant from, Instant to) {
        BigDecimal actualRevenue = nullToZero(bookingRepository.getCompletedRevenue(from, to));
        long toursSold = bookingRepository.countCompletedBookings(from, to);

        BigDecimal expectedRevenue = nullToZero(enquiryQuoteRepository.getOpenPipelineValue(from, to));
        long enquiryCount = enquiryRepository.countCreatedBetween(from, to);

        return new RevenueSummary(actualRevenue, expectedRevenue, toursSold, enquiryCount);
    }

    private static BigDecimal nullToZero(BigDecimal value) {
        return value == null ? BigDecimal.ZERO : value;
    }

    private static double percentChange(BigDecimal previous, BigDecimal current) {
        if (previous == null || previous.signum() == 0) {
            return current != null && current.signum() > 0 ? 100.0 : 0.0;
        }
        return current.subtract(previous)
                .divide(previous, 4, RoundingMode.HALF_UP)
                .multiply(BigDecimal.valueOf(100))
                .doubleValue();
    }
}