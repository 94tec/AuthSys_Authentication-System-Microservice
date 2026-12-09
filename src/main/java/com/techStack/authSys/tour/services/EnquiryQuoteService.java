package com.techStack.authSys.tour.services;

import com.techStack.authSys.common.exception.CustomException;
import com.techStack.authSys.common.exception.ResourceNotFoundException;
import com.techStack.authSys.tour.dto.pdf.QuotePdfData;
import com.techStack.authSys.tour.dto.request.CreateQuoteRequest;
import com.techStack.authSys.tour.dto.response.QuoteResponse;
import com.techStack.authSys.tour.exception.QuoteExpiredException;
import com.techStack.authSys.tour.models.*;
import com.techStack.authSys.tour.notification.EnquiryNotificationService;
import com.techStack.authSys.tour.repository.EnquiryQuoteRepository;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.Year;
import java.util.Set;
import java.util.UUID;

/**
 * Quote lifecycle: DRAFT -> SENT -> ACCEPTED (or DECLINED / EXPIRED / SUPERSEDED / WITHDRAWN).
 * Enquiry lifecycle around it: QUOTED when a quote is sent, ACCEPTED when the customer accepts.
 * Pricing is always calculated on the backend; the frontend never supplies the authoritative total.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EnquiryQuoteService {

    /** A quote may not be valid for longer than this; stale prices are a commercial risk. */
    private static final int MAX_VALIDITY_DAYS = 60;

    /** Enquiry states in which no new quote may be drafted or sent. */
    private static final Set<TourEnquiryStatus> CLOSED_FOR_QUOTING = Set.of(
            TourEnquiryStatus.ACCEPTED, TourEnquiryStatus.CONVERTED, TourEnquiryStatus.COMPLETED,
            TourEnquiryStatus.LOST, TourEnquiryStatus.ARCHIVED);

    private final EnquiryQuoteRepository quoteRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final EnquiryActivityService activityService;
    private final EnquiryOwnershipGuard ownershipGuard;
    private final QuoteStatusTransitions quoteTransitions;
    private final EnquiryStatusTransitions enquiryTransitions;
    private final EnquiryNotificationService notificationService;
    private final TransactionTemplate transactionTemplate;
    private final QuotePdfService quotePdfService;
    private final Clock clock;

    @Value("${app.frontend-base-url}")
    private String frontendBaseUrl;

    // ── Admin: create a DRAFT ────────────────────────────────────────────────

    public Mono<QuoteResponse> createQuote(UUID enquiryId, String adminId, CreateQuoteRequest req) {
        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {

                    TourEnquiry enquiry = ownershipGuard.mustFind(enquiryId);

                    if (CLOSED_FOR_QUOTING.contains(enquiry.getStatus()) || enquiry.getBookingReference() != null) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This enquiry is " + enquiry.getStatus() + " and can no longer be quoted.");
                    }

                    validatePricingRequest(req);
                    validateValidity(req.validUntil());

                    EnquiryQuote quote = EnquiryQuote.builder()
                            .enquiry(enquiry)
                            .quoteNumber(String.format("DMC-Q-%d-%05d",
                                    Year.now(clock).getValue(), quoteRepository.nextQuoteSequence()))
                            .createdByAdminId(adminId)
                            .adultCount(req.adultCount())
                            .childCount(req.childCount())
                            .pricePerAdult(req.pricePerAdult())
                            .pricePerChild(req.pricePerChild())
                            .totalPrice(calculateTotalPrice(req))
                            .currency(req.currency())
                            .validUntil(req.validUntil())
                            .inclusionsNote(req.inclusionsNote())
                            .internalNote(req.internalNote())
                            .status(QuoteStatus.DRAFT)
                            .build();

                    quote = quoteRepository.save(quote);

                    activityService.log(
                            enquiry, ActorType.ADMIN, adminId, ActivityAction.QUOTE_CREATED, null, null,
                            "Quote " + quote.getQuoteNumber() + " drafted for "
                                    + req.adultCount() + " adult(s) and " + req.childCount() + " child(ren)");

                    return quote;
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .map(this::toResponse);
    }

    // ── Admin: send ──────────────────────────────────────────────────────────

    /**
     * Sends the quote, moves the enquiry to QUOTED, and supersedes any quote still
     * awaiting the customer's reply so only one live offer exists at a time.
     */
    public Mono<QuoteResponse> sendQuote(UUID enquiryId, UUID quoteId, String adminId) {

        record SentQuote(EnquiryQuote quote, String tourName, PreferredContact channel, String phone) {}

        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {

                    TourEnquiry enquiry = ownershipGuard.mustFind(enquiryId);

                    EnquiryQuote quote = quoteRepository.findByIdAndEnquiryId(quoteId, enquiryId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Quote not found: " + quoteId));
                    quoteTransitions.assertCanSend(quote);

                    if (enquiry.getBookingReference() != null
                            || quoteRepository.existsByEnquiryIdAndStatus(enquiryId, QuoteStatus.ACCEPTED)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "A quote has already been accepted for this enquiry.");
                    }
                    if (quote.getValidUntil().isBefore(LocalDate.now(clock))) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "This quote's validity date has passed. Create a new quote.");
                    }

                    TourEnquiryStatus from = enquiry.getStatus();
                    enquiryTransitions.assertAllowed(from, TourEnquiryStatus.QUOTED);

                    // Only one live offer: anything still awaiting a reply is superseded.
                    quoteRepository.findAllByEnquiryIdAndStatus(enquiryId, QuoteStatus.SENT).forEach(old -> {
                        old.setStatus(QuoteStatus.SUPERSEDED);
                        quoteRepository.save(old);
                    });

                    quote.setStatus(QuoteStatus.SENT);
                    quote.setSentAt(Instant.now(clock));
                    quote.setSentByAdminId(adminId);
                    quoteRepository.save(quote);

                    enquiry.setStatus(TourEnquiryStatus.QUOTED);
                    enquiryRepository.save(enquiry);

                    // Read lazy data while the session is open.
                    String tourName = enquiry.getTour().getName();

                    // WhatsApp/phone preferred but no number on file: fall back to email.
                    PreferredContact channel = enquiry.getPreferredContact();
                    String phone = enquiry.getPhone();
                    if (channel != PreferredContact.EMAIL && (phone == null || phone.isBlank())) {
                        log.warn("Enquiry {} prefers {} but has no phone on file; falling back to email",
                                enquiry.getId(), channel);
                        channel = PreferredContact.EMAIL;
                    }

                    activityService.log(
                            enquiry, ActorType.ADMIN, adminId, ActivityAction.QUOTE_SENT,
                            from, TourEnquiryStatus.QUOTED,
                            "Quote " + quote.getQuoteNumber() + " sent via " + channel);

                    return new SentQuote(quote, tourName, channel, phone);
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(sent -> {
                    log.info("Quote {}: delivering by email (preferred channel: {})",
                            sent.quote().getQuoteNumber(), sent.channel());
                    return notificationService
                            .sendQuoteReady(sent.quote(), sent.tourName())
                            .thenReturn(sent.quote());
                })
                .map(this::toResponse);
    }

    // ── Customer: accept ─────────────────────────────────────────────────────

    /**
     * Customer accepts a quote. The accepted EnquiryQuote is the authoritative commercial
     * snapshot, and the enquiry moves to ACCEPTED ("awaiting payment") for the admin queue.
     */
    public Mono<QuoteResponse> acceptQuote(UUID enquiryId, UUID quoteId, String customerId) {

        record AcceptedQuote(EnquiryQuote quote, String tourName) {}

        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {

                    TourEnquiry enquiry = ownershipGuard.mustFindOwnedBy(enquiryId, customerId);

                    EnquiryQuote quote = quoteRepository.findByIdAndEnquiryId(quoteId, enquiryId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Quote not found: " + quoteId));

                    quoteTransitions.assertCanAccept(quote);

                    if (quote.getValidUntil().isBefore(LocalDate.now(clock))) {
                        throw new QuoteExpiredException(quote.getId(), quote.getValidUntil());
                    }

                    if (enquiry.getStatus() != TourEnquiryStatus.QUOTED
                            || quoteRepository.existsByEnquiryIdAndStatus(enquiryId, QuoteStatus.ACCEPTED)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This enquiry is no longer open for acceptance.");
                    }

                    quote.setStatus(QuoteStatus.ACCEPTED);
                    quote.setRespondedAt(Instant.now(clock));
                    EnquiryQuote savedQuote = quoteRepository.save(quote);

                    enquiry.setStatus(TourEnquiryStatus.ACCEPTED);
                    enquiryRepository.save(enquiry);

                    String tourName = enquiry.getTour().getName();

                    activityService.log(
                            enquiry, ActorType.CUSTOMER, customerId, ActivityAction.QUOTE_ACCEPTED,
                            TourEnquiryStatus.QUOTED, TourEnquiryStatus.ACCEPTED,
                            "Customer accepted quote " + savedQuote.getQuoteNumber()
                                    + " and agreed to the payment terms");

                    return new AcceptedQuote(savedQuote, tourName);
                }))
                .subscribeOn(Schedulers.boundedElastic())
                // Notification stays outside the DB transaction; the notifier never fails the caller.
                .flatMap(accepted -> notificationService
                        .sendQuoteAcceptedPaymentInstructions(accepted.quote(), accepted.tourName())
                        .thenReturn(accepted.quote()))
                .map(this::toResponse);
    }

    // ── PDF ──────────────────────────────────────────────────────────────────

    public Mono<byte[]> generateQuotePdf(UUID enquiryId, UUID quoteId, String requesterId, boolean isAdminRequest) {
        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {
                    TourEnquiry enquiry = isAdminRequest
                            ? ownershipGuard.mustFind(enquiryId)
                            : ownershipGuard.mustFindOwnedBy(enquiryId, requesterId);

                    EnquiryQuote quote = quoteRepository.findByIdAndEnquiryId(quoteId, enquiryId)
                            .orElseThrow(() -> new ResourceNotFoundException(
                                    HttpStatus.NOT_FOUND, "Quote not found: " + quoteId));

                    // A draft is internal: customers must not be able to fetch it, even by guessing the id.
                    if (!isAdminRequest && quote.getStatus() == QuoteStatus.DRAFT) {
                        throw new ResourceNotFoundException(HttpStatus.NOT_FOUND, "Quote not found: " + quoteId);
                    }

                    Tour tour = enquiry.getTour(); // read while session is open

                    return new QuotePdfData(
                            quote.getQuoteNumber(),
                            enquiry.getFullName(),
                            enquiry.getEmail(),
                            tour.getName(),
                            tour.getDestination(),
                            tour.getCountry(),
                            tour.getDurationDays(),
                            tour.getDurationNights(),
                            enquiry.getPreferredDate(),
                            quote.getAdultCount(),
                            quote.getChildCount(),
                            quote.getPricePerAdult(),
                            quote.getPricePerChild(),
                            quote.getTotalPrice(),
                            quote.getCurrency().name(),
                            quote.getValidUntil(),
                            quote.getInclusionsNote(),
                            frontendBaseUrl + "/verify-quote/" + quote.getId()
                    );
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .map(quotePdfService::generate);
    }

    // ── Validation & pricing ─────────────────────────────────────────────────

    private void validateValidity(LocalDate validUntil) {
        LocalDate today = LocalDate.now(clock);
        if (!validUntil.isAfter(today) || validUntil.isAfter(today.plusDays(MAX_VALIDITY_DAYS))) {
            throw new CustomException(HttpStatus.BAD_REQUEST,
                    "Validity must be between tomorrow and " + MAX_VALIDITY_DAYS + " days from today.");
        }
    }

    private void validatePricingRequest(CreateQuoteRequest req) {
        if (req.adultCount() == null || req.adultCount() < 0) {
            throw bad("Adult count cannot be negative");
        }
        if (req.childCount() == null || req.childCount() < 0) {
            throw bad("Child count cannot be negative");
        }
        if (req.adultCount() == 0 && req.childCount() == 0) {
            throw bad("At least one adult or child is required");
        }
        if (req.pricePerAdult() == null || req.pricePerAdult().signum() <= 0) {
            throw bad("Adult price must be greater than zero");
        }
        // A child price is mandatory whenever children are included.
        if (req.childCount() > 0 && (req.pricePerChild() == null || req.pricePerChild().signum() < 0)) {
            throw bad("Child price is required when children are included");
        }
    }

    private BigDecimal calculateTotalPrice(CreateQuoteRequest req) {
        BigDecimal adultTotal = req.pricePerAdult().multiply(BigDecimal.valueOf(req.adultCount()));
        BigDecimal childTotal = req.childCount() > 0
                ? req.pricePerChild().multiply(BigDecimal.valueOf(req.childCount()))
                : BigDecimal.ZERO;
        return adultTotal.add(childTotal);
    }

    private static CustomException bad(String message) {
        return new CustomException(HttpStatus.BAD_REQUEST, message);
    }

    // ── Mapping ──────────────────────────────────────────────────────────────

    private QuoteResponse toResponse(EnquiryQuote quote) {
        return new QuoteResponse(
                quote.getId(),
                quote.getEnquiry().getId(),
                quote.getAdultCount(),
                quote.getChildCount(),
                quote.getPricePerAdult(),
                quote.getPricePerChild(),
                quote.getTotalPrice(),
                quote.getCurrency(),
                quote.getValidUntil(),
                quote.getInclusionsNote(),
                quote.getStatus(),
                quote.getSentAt(),
                quote.getRespondedAt()
        );
    }
}