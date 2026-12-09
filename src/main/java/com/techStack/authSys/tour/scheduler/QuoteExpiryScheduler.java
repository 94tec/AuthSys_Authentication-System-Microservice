package com.techStack.authSys.tour.scheduler;

import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.QuoteStatus;
import com.techStack.authSys.tour.repository.EnquiryQuoteRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

/**
 * Marks SENT quotes whose validity date has passed as EXPIRED, so they leave the
 * "awaiting reply" views and can no longer be accepted. Runs shortly after midnight Nairobi time.
 * Assumes scheduling is already enabled (AppreciationNoteScheduler uses it). Single instance only.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class QuoteExpiryScheduler {

    private final EnquiryQuoteRepository quoteRepository;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    @Scheduled(cron = "0 15 0 * * *", zone = "Africa/Nairobi")
    public void expireLapsedQuotes() {
        Integer expired = transactionTemplate.execute(status -> {
            List<EnquiryQuote> lapsed = quoteRepository
                    .findAllByStatusAndValidUntilBefore(QuoteStatus.SENT, LocalDate.now(clock));
            lapsed.forEach(q -> {
                q.setStatus(QuoteStatus.EXPIRED);
                q.setRespondedAt(Instant.now(clock));
            });
            quoteRepository.saveAll(lapsed);
            return lapsed.size();
        });
        log.info("Quote expiry sweep finished: {} quote(s) expired", expired);
    }
}
