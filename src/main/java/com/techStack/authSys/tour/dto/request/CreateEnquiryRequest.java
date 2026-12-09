package com.techStack.authSys.tour.dto.request;

import com.google.firebase.database.annotations.NotNull;
import com.techStack.authSys.tour.models.PreferredContact;
import jakarta.validation.constraints.*;

import java.time.LocalDate;


public record CreateEnquiryRequest(
        @NotBlank @Size(max = 150) String fullName,
        @NotBlank @Email @Size(max = 255) String email,
        @Size(max = 30) @Pattern(regexp = "^[+0-9 ()\\-]{7,30}$") String phone,
        @NotNull PreferredContact preferredContact,
        @FutureOrPresent LocalDate preferredDate,
        Boolean flexibleDates,
        @NotNull @Min(1) @Max(50) Integer groupSizeAdults,
        @Min(0) @Max(50) Integer groupSizeChildren,
        @Size(max = 100) String budgetRange,
        @Size(max = 2000) String requirements,
        @Size(max = 50) String source,
        @NotNull @AssertTrue(message = "Consent is required") Boolean consent
) {}