package com.techStack.authSys.tour.controller;

import com.techStack.authSys.tour.dto.response.EnquiryStatRow;
import com.techStack.authSys.tour.repository.EnquiryStatsRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

@RestController
@RequestMapping("/api/admin/analytics")
@RequiredArgsConstructor
public class AdminAnalyticsController {

    private final EnquiryStatsRepository repository;
    private final Clock clock;

    @GetMapping("/enquiries")
    @PreAuthorize("hasRole('ADMIN')")
    public Mono<List<EnquiryStatRow>> enquiries(@RequestParam(defaultValue = "30") int days) {
        Instant since = clock.instant().minus(Math.max(1, Math.min(days, 365)), ChronoUnit.DAYS);
        return Mono.fromCallable(() -> repository.summarise(since))
                .subscribeOn(Schedulers.boundedElastic());
    }
}