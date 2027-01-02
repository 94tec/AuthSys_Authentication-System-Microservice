package com.techStack.authSys.tour.controller;

import com.google.firebase.auth.AuthErrorCode;
import com.google.firebase.auth.FirebaseAuthException;
import com.google.firebase.auth.UserRecord;
import com.google.firebase.auth.FirebaseAuth;
import com.techStack.authSys.auth.context.CustomUserDetails;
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
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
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
    private final FirebaseAuth firebaseAuth;

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SUPER_ADMIN', 'MANAGER', 'OPERATOR')")
    public Mono<Map<String, Object>> create(@Valid @RequestBody Request request) {

        return ReactiveSecurityContextHolder.getContext()
                .switchIfEmpty(Mono.error(
                        new org.springframework.security.authentication.AuthenticationCredentialsNotFoundException(
                                "Authentication is required"
                        )
                ))
                .map(context -> context.getAuthentication())
                .filter(authentication ->
                        authentication != null && authentication.isAuthenticated()
                )
                .switchIfEmpty(Mono.error(
                        new org.springframework.security.authentication.AuthenticationCredentialsNotFoundException(
                                "Authenticated staff member not found"
                        )
                ))
                .flatMap(authentication -> {

                    Object principal = authentication.getPrincipal();

                    if (!(principal instanceof CustomUserDetails userDetails)) {
                        return Mono.error(new IllegalStateException(
                                "Expected CustomUserDetails but received: "
                                        + principal.getClass().getName()
                        ));
                    }

                    String staffId = userDetails.getUserId();

                    if (staffId == null || staffId.isBlank()) {
                        return Mono.error(new IllegalStateException(
                                "Authenticated staff UID is missing"
                        ));
                    }

                    return Mono.fromCallable(() -> transaction.execute(status -> {

                        Tour tour = tours.findByIdAndDeletedFalse(request.tourId())
                                .orElseThrow(() -> new ResourceNotFoundException(
                                        HttpStatus.NOT_FOUND,
                                        "Tour not found: " + request.tourId()
                                ));

                        String customerEmail = request.email()
                                .trim()
                                .toLowerCase(Locale.ROOT);

                        // Resolve customer ownership from Firebase, never from the request.
                        String customerUid = resolveVerifiedCustomerUid(customerEmail);

                        // Existing verified customer -> immediately visible in My Enquiries.
                        // New/unverified customer -> pending ownership until securely claimed.
                        String enquiryOwner = customerUid != null
                                ? customerUid
                                : "manual:" + UUID.randomUUID();

                        TourEnquiry enquiry = TourEnquiry.builder()
                                .tour(tour)
                                .userId(enquiryOwner)
                                .fullName(request.fullName().trim())
                                .email(customerEmail)
                                .phone(request.phone().trim())
                                .preferredContact(PreferredContact.WHATSAPP)
                                .preferredDate(request.preferredDate())
                                .groupSizeAdults(request.adults())
                                .groupSizeChildren(request.children())
                                .requirements(request.requirements())
                                .source("whatsapp-manual")
                                .utmSource("whatsapp")
                                .consent(true)
                                .build();

                        // Staff remains the creator, not the customer.
                        enquiry.setCreatedBy(staffId);
                        enquiry.setLastModifiedBy(staffId);

                        TourEnquiry saved = enquiries.save(enquiry);

                        return Map.<String, Object>of(
                                "id", saved.getId(),
                                "createdBy", saved.getCreatedBy(),
                                "customerLinked", customerUid != null
                        );

                    })).subscribeOn(Schedulers.boundedElastic());
                });
    }

    /**
     * Resolves an existing customer using their verified Firebase email.
     *
     * Returns null when no Firebase account exists or the account's
     * email has not yet been verified.
     *
     * Never trusts a Firebase UID supplied by the frontend.
     */
    private String resolveVerifiedCustomerUid(String email) {
        try {
            UserRecord firebaseUser = firebaseAuth.getUserByEmail(email);

            if (!firebaseUser.isEmailVerified()) {
                return null;
            }

            return firebaseUser.getUid();

        } catch (FirebaseAuthException exception) {

            if (exception.getAuthErrorCode() == AuthErrorCode.USER_NOT_FOUND) {
                return null;
            }

            throw new IllegalStateException(
                    "Unable to verify the WhatsApp enquiry customer identity",
                    exception
            );
        }
    }
}