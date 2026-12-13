package com.techStack.authSys.tour.controller;

import com.techStack.authSys.payment.dto.response.CashSummaryResponse;
import com.techStack.authSys.payment.service.CashSummaryService;
import com.techStack.authSys.tour.dto.response.RevenueDashboardResponse;
import com.techStack.authSys.tour.services.RevenueDashboardService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

@RestController
@RequestMapping("/api/admin/dashboard")
@RequiredArgsConstructor
public class AdminDashboardController {

    private final RevenueDashboardService revenueDashboardService;
    private final CashSummaryService cashSummaryService;

    /** Booking-based totals (legacy; currencies are combined). */
    @GetMapping("/revenue")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN','MANAGER')")
    public Mono<ResponseEntity<RevenueDashboardResponse>> revenue() {
        return revenueDashboardService.getRevenueDashboard()
                .map(body -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body));
    }

    /** Verified cash received per currency, plus what is still owed and waiting. */
    @GetMapping("/cash")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN','MANAGER')")
    public Mono<ResponseEntity<CashSummaryResponse>> cash() {
        return cashSummaryService.getCashSummary()
                .map(body -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body));
    }
}