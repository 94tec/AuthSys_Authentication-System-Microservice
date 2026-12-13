package com.techStack.authSys.tour.controller;

import com.techStack.authSys.auth.context.CustomUserDetails;
import com.techStack.authSys.payment.dto.request.SubmitPaymentRequest;
import com.techStack.authSys.payment.dto.response.PaymentSubmissionResponse;
import com.techStack.authSys.payment.service.PaymentSubmissionService;
import com.techStack.authSys.tour.dto.request.CreateEnquiryRequest;
import com.techStack.authSys.tour.dto.response.*;
import com.techStack.authSys.tour.models.TourEnquiryStatus;
import com.techStack.authSys.tour.services.EnquiryLifecycleService;
import com.techStack.authSys.tour.services.EnquiryQuoteService;
import com.techStack.authSys.tour.services.TourEnquiryService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;

/**
 * Enquiry endpoints used by customers (and the staff list-by-tour view).
 * Admin-only enquiry management stays in AdminEnquiryController under /api/admin/enquiries.
 *
 * Every /me/** method resolves the owner from the authenticated principal. An id
 * from the URL is never trusted on its own; the services return 404 for a record
 * that belongs to someone else.
 */
@Slf4j
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
@PreAuthorize("isAuthenticated()")
public class EnquiryController {

    private final TourEnquiryService tourEnquiryService;
    private final EnquiryLifecycleService lifecycleService;
    private final EnquiryQuoteService quoteService;
    private final PaymentSubmissionService paymentSubmissionService;

    // ── Per-tour ─────────────────────────────────────────────────────

    @PostMapping("/tours/{tourId}/enquiries")
    public Mono<ResponseEntity<EnquiryResponse>> create(
            @PathVariable UUID tourId,
            @Valid @RequestBody CreateEnquiryRequest request,
            @AuthenticationPrincipal CustomUserDetails user) {
        return tourEnquiryService.createEnquiry(tourId, user.getUserId(), request)
                .map(res -> ResponseEntity.status(HttpStatus.CREATED).body(res));
    }

    @GetMapping("/tours/{tourId}/enquiries")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN','MANAGER','OPERATOR')") // method-level overrides class-level
    public Mono<ResponseEntity<?>> listForTour(
            @PathVariable UUID tourId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return tourEnquiryService.listForTour(tourId,
                        PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 100)))
                .map(ResponseEntity::ok);
    }

    // ── Customer self-service ────────────────────────────────────────

    @GetMapping("/me/enquiries")
    public Mono<Page<EnquirySummaryResponse>> myEnquiries(
            @RequestParam(required = false) TourEnquiryStatus status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @AuthenticationPrincipal CustomUserDetails user) {
        return lifecycleService.myEnquiries(user.getUserId(), status,
                PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 50)));
    }

    @GetMapping("/me/enquiries/{id}")
    public Mono<EnquiryDetailResponse> myEnquiryDetail(
            @PathVariable UUID id,
            @AuthenticationPrincipal CustomUserDetails user) {
        return lifecycleService.getMyDetail(id, user.getUserId());
    }

    public record AcceptQuoteRequest(
            @AssertTrue(message = "You must accept the payment terms to continue") boolean termsAccepted) {
    }

    @PostMapping("/me/enquiries/{enquiryId}/quotes/{quoteId}/accept")
    public Mono<QuoteResponse> acceptQuote(
            @PathVariable UUID enquiryId, @PathVariable UUID quoteId,
            @Valid @RequestBody AcceptQuoteRequest req,
            @AuthenticationPrincipal CustomUserDetails user) {
        return quoteService.acceptQuote(enquiryId, quoteId, user.getUserId());
    }

    @PostMapping("/me/enquiries/{enquiryId}/quotes/{quoteId}/payment-submissions")
    public Mono<PaymentSubmissionResponse> submitPayment(
            @PathVariable UUID enquiryId, @PathVariable UUID quoteId,
            @Valid @RequestBody SubmitPaymentRequest req,
            @AuthenticationPrincipal CustomUserDetails user) {
        return paymentSubmissionService.submitPayment(enquiryId, quoteId, user.getUserId(), req);
    }

    @GetMapping("/me/enquiries/{enquiryId}/payment-submissions")
    public Mono<List<PaymentSubmissionResponse>> myPaymentSubmissions(
            @PathVariable UUID enquiryId, @AuthenticationPrincipal CustomUserDetails user) {
        return paymentSubmissionService.listForEnquiry(enquiryId, user.getUserId());
    }

    @GetMapping("/me/enquiries/{enquiryId}/quotes/{quoteId}/pdf")
    public Mono<ResponseEntity<byte[]>> downloadMyQuotePdf(
            @PathVariable UUID enquiryId, @PathVariable UUID quoteId,
            @AuthenticationPrincipal CustomUserDetails user) {
        log.info("Quote PDF requested: enquiry={}, quote={}", enquiryId, quoteId);
        return quoteService.generateQuotePdf(enquiryId, quoteId, user.getUserId(), false)
                .doOnError(e -> log.error("Quote PDF failed for quote {}", quoteId, e))
                .map(bytes -> ResponseEntity.ok()
                        .contentType(MediaType.APPLICATION_PDF)
                        .header(HttpHeaders.CONTENT_DISPOSITION, "inline; filename=\"quote-" + quoteId + ".pdf\"")
                        .header(HttpHeaders.CACHE_CONTROL, "no-store")
                        .header("X-Content-Type-Options", "nosniff")
                        .body(bytes));
    }
}