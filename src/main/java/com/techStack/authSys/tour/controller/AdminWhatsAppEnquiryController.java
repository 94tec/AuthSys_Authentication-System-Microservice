package com.techStack.authSys.tour.controller;

import com.techStack.authSys.common.exception.ResourceNotFoundException;
import com.techStack.authSys.tour.models.PreferredContact;
import com.techStack.authSys.tour.models.Tour;
import com.techStack.authSys.tour.models.TourEnquiry;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import com.techStack.authSys.tour.repository.TourRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.time.LocalDate;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/admin/whatsapp-enquiries")
@RequiredArgsConstructor
public class AdminWhatsAppEnquiryController {

    public record Request(
            @NotNull UUID tourId,
            @NotBlank @Size(max = 120) String fullName,
            @NotBlank @Email @Size(max = 255) String email,
            @NotBlank @Size(max = 32) String phone,
            LocalDate preferredDate,
            @Min(1) int adults,
            @Min(0) int children,
            @Size(max = 2000) String requirements,
            @AssertTrue boolean consent) {}

    private final TourEnquiryRepository enquiries;
    private final TourRepository tours;
    private final TransactionTemplate transaction;

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('ADMIN')")
    public Mono<Map<String, Object>> create(@Valid @RequestBody Request r) {
        return Mono.fromCallable(() -> transaction.execute(status -> {
            Tour tour = tours.findByIdAndDeletedFalse(r.tourId())
                    .orElseThrow(() -> new ResourceNotFoundException(
                            HttpStatus.NOT_FOUND, "Tour not found: " + r.tourId()));

            TourEnquiry saved = enquiries.save(TourEnquiry.builder()
                    .tour(tour)
                    .userId("manual:" + UUID.randomUUID()) // no login account
                    .fullName(r.fullName().trim())
                    .email(r.email().trim().toLowerCase(Locale.ROOT))
                    .phone(r.phone().trim())
                    .preferredContact(PreferredContact.WHATSAPP)
                    .preferredDate(r.preferredDate())
                    .groupSizeAdults(r.adults())
                    .groupSizeChildren(r.children())
                    .requirements(r.requirements())
                    .source("whatsapp-manual")
                    .utmSource("whatsapp")
                    .consent(true)
                    .build());

            return Map.<String, Object>of("id", saved.getId());
        })).subscribeOn(Schedulers.boundedElastic());
    }
}