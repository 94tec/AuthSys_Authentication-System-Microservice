package com.techStack.authSys.tour.notification;

import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.notification.service.EmailServiceInstance;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.Tour;
import com.techStack.authSys.tour.models.TourEnquiry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Injects the CONCRETE EmailServiceInstance rather than the EmailService
 * interface, because sendTemplatedEmail() is only defined on the concrete
 * class in this codebase. If you later promote it onto the interface,
 * switch this back to the interface type.
 *
 * Every method swallows delivery failures (a committed business action must
 * never look failed because an email bounced) but logs them at ERROR so a
 * failed send is visible.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EnquiryNotificationServiceImpl implements EnquiryNotificationService {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH);

    private final EmailServiceInstance emailService;
    private final Clock clock;

    @Value("${enquiry.notification.internal-recipient}")
    private String internalRecipient;

    /** Customer-facing site (portal, /me/**). */
    @Value("${app.frontend-base-url}")
    private String frontendBaseUrl;

    /** Admin UI. Falls back to the customer site until app.admin-base-url is set. */
    @Value("${app.admin-base-url:${app.frontend-base-url}}")
    private String adminBaseUrl;

    // ── Enquiry received ─────────────────────────────────────────────────────

    @Override
    public Mono<Void> sendLeadNotification(TourEnquiry enquiry, String tourName) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("enquiryName", enquiry.getFullName());
        vars.put("enquiryEmail", enquiry.getEmail());
        vars.put("enquiryPhone", enquiry.getPhone() != null ? enquiry.getPhone() : "-");
        vars.put("preferredContact", enquiry.getPreferredContact() != null ? enquiry.getPreferredContact() : "-");
        vars.put("tourName", tourName);
        vars.put("preferredDate", fmt(enquiry.getPreferredDate(), "Not specified"));
        vars.put("preferredDates", enquiry.getPreferredDate());
        vars.put("groupSizeAdults", enquiry.getGroupSizeAdults() != null ? enquiry.getGroupSizeAdults() : 0);
        vars.put("groupSizeChildren", enquiry.getGroupSizeChildren() != null ? enquiry.getGroupSizeChildren() : 0);
        vars.put("budgetRange", enquiry.getBudgetRange() != null ? enquiry.getBudgetRange() : "Not specified");
        vars.put("requirements", enquiry.getRequirements() != null ? enquiry.getRequirements() : "None provided");
        vars.put("adminUrl", adminBaseUrl + "/admin/enquiries?highlight=" + enquiry.getId());
        vars.put("receivedAt", clock.instant());

        return deliver(internalRecipient,
                String.format("New enquiry: %s - %s", tourName, enquiry.getFullName()),
                "emails/enquiries/lead-notification", vars,
                "lead notification", enquiry.getId());
    }

    @Override
    public Mono<Void> sendAutoReply(TourEnquiry enquiry, String tourName) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("preferredContact", enquiry.getPreferredContact() != null
                ? enquiry.getPreferredContact().toString().toLowerCase()
                : "email");

        return deliver(enquiry.getEmail(),
                "We've received your request - Kivana Trails & Safaris",
                "emails/enquiries/auto-reply", vars,
                "auto-reply", enquiry.getId());
    }

    // ── Quote ────────────────────────────────────────────────────────────────

    @Override
    public Mono<Void> sendQuoteReady(EnquiryQuote quote, String tourName) {
        TourEnquiry enquiry = quote.getEnquiry();

        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("totalPrice", quote.getTotalPrice());
        vars.put("currency", quote.getCurrency().name());
        vars.put("validUntil", quote.getValidUntil().format(DATE));
        vars.put("portalUrl", portalUrl(enquiry));

        return deliver(enquiry.getEmail(),
                String.format("Your quote for %s is ready", tourName),
                "emails/enquiries/quote-ready", vars,
                "quote-ready notice", quote.getId());
    }

    @Override
    public Mono<Void> sendQuoteAcceptedPaymentInstructions(EnquiryQuote quote, String tourName) {
        TourEnquiry enquiry = quote.getEnquiry();

        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("totalPrice", quote.getTotalPrice());
        vars.put("currency", quote.getCurrency().name());
        vars.put("paymentUrl", portalUrl(enquiry));

        return deliver(enquiry.getEmail(),
                String.format("Next step: complete your payment for %s", tourName),
                "emails/enquiries/quote-accepted", vars,
                "quote-accepted notice", quote.getId());
    }

    // ── Payments ─────────────────────────────────────────────────────────────

    @Override
    public Mono<Void> sendPaymentSubmittedAdminAlert(
            PaymentSubmission submission, TourEnquiry enquiry, String tourName, boolean isBalancePayment) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("customerName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("channel", submission.getChannel());
        vars.put("referenceCode", submission.getReferenceCode());
        vars.put("amountPaid", submission.getAmountPaid());
        vars.put("currency", submission.getQuote().getCurrency().name());
        vars.put("isBalancePayment", isBalancePayment);
        vars.put("adminUrl", adminBaseUrl + "/admin/payments?highlight=" + submission.getId());

        String subject = (isBalancePayment ? "Balance payment claim: " : "Payment claim submitted: ")
                + tourName + " - " + enquiry.getFullName();

        return deliver(internalRecipient, subject,
                "emails/enquiries/payment-submitted", vars,
                "payment-submitted alert", submission.getId());
    }

    @Override
    public Mono<Void> sendPaymentVerifiedCustomerNotice(TourEnquiry enquiry, String tourName, PaymentSubmission submission) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("amountPaid", submission.getAmountPaid());
        vars.put("currency", submission.getQuote().getCurrency().name());

        return deliver(enquiry.getEmail(),
                "Payment verified: " + tourName,
                "emails/enquiries/payment-verified", vars,
                "payment-verified notice", submission.getId());
    }

    @Override
    public Mono<Void> sendBalancePaymentConfirmed(
            TourEnquiry enquiry, String tourName, PaymentSubmission submission,
            String bookingReference, BigDecimal remainingBalance) {
        boolean fullyPaid = remainingBalance.signum() <= 0;

        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        vars.put("bookingReference", bookingReference);
        vars.put("amountPaid", submission.getAmountPaid());
        vars.put("remainingBalance", remainingBalance);
        vars.put("currency", submission.getQuote().getCurrency().name());
        vars.put("fullyPaid", fullyPaid);

        return deliver(enquiry.getEmail(),
                (fullyPaid ? "Fully paid: " : "Balance payment received: ") + tourName,
                "emails/enquiries/balance-payment-confirmed", vars,
                "balance-payment-confirmed notice", bookingReference);
    }

    // ── Booking ──────────────────────────────────────────────────────────────

    @Override
    public Mono<Void> sendBookingConfirmedWithItinerary(
            TourEnquiry enquiry, Booking booking, Tour tour, String pickupLocation, LocalTime pickupTime) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tour.getName());
        vars.put("bookingReference", booking.getBookingReference());
        vars.put("travelStartDate", fmt(enquiry.getTravelStartDate(), "-"));
        vars.put("travelEndDate", fmt(enquiry.getTravelEndDate(), "-"));
        vars.put("pickupLocation", pickupLocation != null ? pickupLocation : "To be confirmed by our team");
        vars.put("pickupTime", pickupTime != null ? pickupTime.toString() : "To be confirmed");
        vars.put("itinerary", tour.getItinerary());
        vars.put("inclusions", tour.getInclusions());
        vars.put("exclusions", tour.getExclusions());
        vars.put("importantInformation", tour.getImportantInformation());
        vars.put("totalPrice", booking.getTotalPrice());
        vars.put("currency", booking.getCurrency());
        vars.put("portalUrl", portalUrl(enquiry));

        return deliver(enquiry.getEmail(),
                String.format("Booking confirmed: %s (%s)", tour.getName(), booking.getBookingReference()),
                "emails/enquiries/booking-confirmed-full", vars,
                "booking confirmation", booking.getBookingReference());
    }

    @Override
    public Mono<Void> sendBookingConfirmed(Booking booking) {
        boolean fullyPaid = booking.getBalanceAmount() == null || booking.getBalanceAmount().signum() <= 0;

        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", booking.getCustomerName());
        vars.put("tourName", booking.getTourName());
        vars.put("bookingReference", booking.getBookingReference());
        vars.put("tourDate", fmt(booking.getTourDate(), "To be confirmed"));
        vars.put("travelerCount", booking.getTravelerCount());
        vars.put("totalPrice", booking.getTotalPrice());
        vars.put("amountPaid", booking.getAmountPaid());
        vars.put("balanceAmount", booking.getBalanceAmount());
        vars.put("currency", booking.getCurrency());
        vars.put("fullyPaid", fullyPaid);
        vars.put("paymentReference", booking.getPaymentReference() != null ? booking.getPaymentReference() : "-");
        vars.put("portalUrl", frontendBaseUrl + "/me/bookings"); // adjust to your real customer bookings route

        return deliver(booking.getCustomerEmail(),
                String.format("Booking confirmed: %s (%s)", booking.getTourName(), booking.getBookingReference()),
                "emails/booking_confirmed", vars,
                "booking confirmation", booking.getBookingReference());
    }

    // ── Closing the loop ─────────────────────────────────────────────────────

    @Override
    public Mono<Void> sendFollowUpClosed(TourEnquiry enquiry, String tourName) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);

        return deliver(enquiry.getEmail(),
                String.format("Regarding your %s enquiry", tourName),
                "emails/enquiries/followup-closed", vars,
                "follow-up-closed notice", enquiry.getId());
    }

    @Override
    public Mono<Void> sendAppreciationNote(TourEnquiry enquiry, String tourName) {
        Map<String, Object> vars = new HashMap<>();
        vars.put("fullName", enquiry.getFullName());
        vars.put("tourName", tourName);
        // null (not "-") when unknown, so the template simply omits the date range
        vars.put("travelStartDate", fmt(enquiry.getTravelStartDate(), null));
        vars.put("travelEndDate", fmt(enquiry.getTravelEndDate(), null));

        return deliver(enquiry.getEmail(),
                String.format("Thank you for traveling with Kivana Trails & Safaris - %s", tourName),
                "emails/enquiries/appreciation-note", vars,
                "appreciation note", enquiry.getId());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private Mono<Void> deliver(String to, String subject, String template,
                               Map<String, Object> vars, String what, Object id) {
        return emailService.sendTemplatedEmail(to, subject, template, vars)
                .doOnSuccess(v -> log.info("{} sent for {}", what, id))
                .onErrorResume(e -> {
                    log.error("FAILED to send {} for {}: {}", what, id, e.getMessage());
                    return Mono.empty();
                });
    }

    private String portalUrl(TourEnquiry enquiry) {
        return frontendBaseUrl + "/me/enquiries/" + enquiry.getId();
    }

    private static String fmt(LocalDate date, String fallback) {
        return date != null ? date.format(DATE) : fallback;
    }
}