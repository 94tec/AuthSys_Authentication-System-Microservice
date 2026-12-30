package com.techStack.authSys.tour.dto.request;

import com.techStack.authSys.tour.models.PreferredContact;
import jakarta.validation.constraints.*;

        import java.time.LocalDate;

/**
 * Public-facing input: every field is bounded so a signed-in user can't push
 * oversized or malformed data into the database or into outgoing email.
 * Optional fields stay optional so existing forms keep working; consent does not.
 */
public record CreateEnquiryRequest(
        @NotBlank @Size(max = 150) String fullName,
        @NotBlank @Email @Size(max = 255) String email,
        @Size(max = 30) @Pattern(regexp = "^[+0-9 ()\\-]{7,30}$", message = "Enter a valid phone number") String phone,
        PreferredContact preferredContact,
        @FutureOrPresent LocalDate preferredDate,
        Boolean flexibleDates,
        @Min(1) @Max(50) Integer groupSizeAdults,
        @Min(0) @Max(50) Integer groupSizeChildren,
        @Size(max = 100) String budgetRange,
        @Size(max = 2000) String requirements,
        @Size(max = 50) String source,
        @NotNull(message = "Consent is required") @AssertTrue(message = "Consent is required") Boolean consent,

        @Size(max = 100) String utmSource,
        @Size(max = 100) String utmMedium,
        @Size(max = 100) String utmCampaign,
        @Size(max = 100) String utmContent,
        @Size(max = 255) String referrer,
        @Size(max = 255) String landingPage
) {}