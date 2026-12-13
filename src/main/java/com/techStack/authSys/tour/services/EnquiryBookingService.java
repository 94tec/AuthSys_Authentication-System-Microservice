package com.techStack.authSys.tour.services;

import com.techStack.authSys.availability.models.AvailabilityStatus;
import com.techStack.authSys.availability.models.TourAvailability;
import com.techStack.authSys.availability.repository.TourAvailabilityRepository;
import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.booking.models.BookingStatus;
import com.techStack.authSys.booking.models.BookingTraveler;
import com.techStack.authSys.booking.models.PaymentStatus;
import com.techStack.authSys.booking.repository.BookingRepository;
import com.techStack.authSys.booking.service.BookingService;
import com.techStack.authSys.common.exception.CustomException;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.payment.models.PaymentSubmissionStatus;
import com.techStack.authSys.payment.repository.PaymentSubmissionRepository;
import com.techStack.authSys.tour.dto.request.CreateBookingFromPaymentRequest;
import com.techStack.authSys.tour.dto.response.BookingCreatedResponse;
import com.techStack.authSys.tour.models.*;
import com.techStack.authSys.tour.notification.EnquiryNotificationService;
import com.techStack.authSys.tour.repository.TourEnquiryRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.LocalDate;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

/**
 * Turns an accepted quote plus verified money into a booking.
 *
 * Rules enforced here (all inside one transaction, with the enquiry row locked):
 *  - the clicked submission must be VERIFIED, and the enquiry must have no booking yet;
 *  - every VERIFIED submission for the quote that isn't on a booking counts, using the
 *    amount staff confirmed (verifiedAmount), never the amount the customer typed;
 *  - the verified total must reach the required deposit before a booking exists;
 *  - the slot must be open, in the future and large enough.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EnquiryBookingService {

    private final PaymentSubmissionRepository paymentSubmissionRepository;
    private final TourEnquiryRepository enquiryRepository;
    private final TourAvailabilityRepository availabilityRepository;
    private final BookingRepository bookingRepository;
    private final BookingService bookingService;
    private final EnquiryActivityService activityService;
    private final EnquiryStatusTransitions enquiryTransitions;
    private final EnquiryNotificationService notificationService;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    /**
     * Share of the quote total that must be verified before a booking is created.
     * Defaults to 100 (full payment) until your payment terms are decided; set
     * app.payments.deposit-percent=30 (for example) to allow deposit bookings.
     */
    @Value("${app.payments.deposit-percent:100}")
    private BigDecimal depositPercent;

    public Mono<BookingCreatedResponse> createBookingFromVerifiedPayment(
            UUID paymentSubmissionId, String adminId, CreateBookingFromPaymentRequest req
    ) {
        record Created(Booking booking, TourEnquiry enquiry, Tour tour, TourAvailability slot) {}

        return Mono.fromCallable(() -> transactionTemplate.execute(status -> {

                    PaymentSubmission submission = paymentSubmissionRepository
                            .findByIdWithQuote(paymentSubmissionId)
                            .orElseThrow(() -> new CustomException(
                                    HttpStatus.NOT_FOUND, "Payment submission not found: " + paymentSubmissionId));

                    if (submission.getStatus() != PaymentSubmissionStatus.VERIFIED) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Cannot create a booking until payment is VERIFIED. Current status: "
                                        + submission.getStatus());
                    }

                    EnquiryQuote quote = submission.getQuote();

                    // Lock the enquiry so two admins can't both create a booking for it.
                    TourEnquiry enquiry = enquiryRepository.findByIdForUpdate(quote.getEnquiry().getId())
                            .orElseThrow(() -> new CustomException(HttpStatus.NOT_FOUND, "Enquiry not found"));
                    Tour tour = enquiry.getTour();

                    if (enquiry.getBookingReference() != null) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This enquiry already has a booking: " + enquiry.getBookingReference());
                    }
                    enquiryTransitions.assertAllowed(enquiry.getStatus(), TourEnquiryStatus.CONVERTED);

                    // ── Money: everything verified for this quote that no booking owns yet ──
                    List<PaymentSubmission> pool =
                            paymentSubmissionRepository.findVerifiedUnlinkedByQuoteId(quote.getId());
                    if (pool.stream().noneMatch(s -> s.getId().equals(submission.getId()))) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This payment is already linked to a booking.");
                    }

                    BigDecimal total = quote.getTotalPrice();
                    BigDecimal paid = pool.stream()
                            .map(PaymentSubmission::getVerifiedAmount)
                            .filter(a -> a != null)
                            .reduce(BigDecimal.ZERO, BigDecimal::add)
                            .min(total);

                    BigDecimal deposit = total.multiply(depositPercent)
                            .divide(BigDecimal.valueOf(100), 2, RoundingMode.HALF_UP)
                            .min(total);

                    if (paid.compareTo(deposit) < 0) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Verified payments (" + paid + ") are below the required deposit ("
                                        + deposit + " " + quote.getCurrency() + ").");
                    }

                    // ── Party and slot ──
                    int requestedCount = quote.getAdultCount() + quote.getChildCount();
                    if (req.travelers().size() != requestedCount) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Traveler list size (" + req.travelers().size()
                                        + ") must match the quoted party size (" + requestedCount + ")");
                    }

                    TourAvailability slot = availabilityRepository.findById(req.availabilityId())
                            .orElseThrow(() -> new CustomException(
                                    HttpStatus.NOT_FOUND, "Availability slot not found: " + req.availabilityId()));

                    if (!slot.getTour().getId().equals(tour.getId())) {
                        throw new CustomException(HttpStatus.BAD_REQUEST,
                                "Availability slot does not belong to the quoted tour");
                    }
                    if (slot.getStatus() == AvailabilityStatus.CLOSED
                            || slot.getStatus() == AvailabilityStatus.CANCELLED
                            || slot.getDate().isBefore(LocalDate.now(clock))) {
                        throw new CustomException(HttpStatus.CONFLICT, "This tour date is no longer available");
                    }

                    long existing = bookingRepository.countActiveBookingForCustomerOnSlot(
                            slot.getId(), enquiry.getUserId());
                    if (existing > 0) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "This customer already has an active booking for this tour date");
                    }
                    if (!slot.hasAvailability(requestedCount)) {
                        throw new CustomException(HttpStatus.CONFLICT,
                                "Not enough slots available. Requested: " + requestedCount
                                        + ", available: " + slot.getAvailableSlots());
                    }

                    // ── Booking ──
                    String bookingReference = bookingService.generateBookingReference();

                    BigDecimal pricePerTraveler = quote.getAdultCount() > 0
                            ? quote.getPricePerAdult()
                            : quote.getPricePerChild();

                    PaymentSubmission latest = pool.stream()
                            .max(Comparator.comparing(PaymentSubmission::getVerifiedAt,
                                    Comparator.nullsFirst(Comparator.naturalOrder())))
                            .orElse(submission);

                    Booking booking = Booking.builder()
                            .bookingReference(bookingReference)
                            .customerId(enquiry.getUserId())
                            .customerEmail(enquiry.getEmail())
                            .customerName(enquiry.getFullName())
                            .tour(tour)
                            .availability(slot)
                            .tourDate(slot.getDate())
                            .tourName(tour.getName())
                            .travelerCount(requestedCount)
                            .numberOfAdults(quote.getAdultCount())
                            .numberOfChildren(quote.getChildCount())
                            .pricePerTraveler(pricePerTraveler)
                            .subtotal(total)
                            .discount(BigDecimal.ZERO)
                            .totalPrice(total)
                            .currency(quote.getCurrency().name())
                            .depositAmount(deposit)
                            .amountPaid(paid)
                            .balanceAmount(total.subtract(paid).max(BigDecimal.ZERO))
                            .paymentStatus(paid.compareTo(total) >= 0
                                    ? PaymentStatus.PAID : PaymentStatus.PARTIALLY_PAID)
                            .status(BookingStatus.CONFIRMED) // deposit already verified above
                            .paymentReference(latest.getReferenceCode())
                            .paidAt(latest.getVerifiedAt())
                            .specialRequests(req.specialInstructions())
                            .build();

                    for (int i = 0; i < req.travelers().size(); i++) {
                        CreateBookingFromPaymentRequest.TravelerInfo t = req.travelers().get(i);
                        booking.addTraveler(BookingTraveler.builder()
                                .fullName(t.fullName())
                                .dateOfBirth(t.dateOfBirth())
                                .passportNumber(t.passportNumber())
                                .nationality(t.nationality())
                                .dietaryNotes(t.dietaryNotes())
                                .leadTraveler(i == 0)
                                .build());
                    }

                    // Same order as BookingService.createBooking: reserve and save the slot
                    // first (triggers the @Version check), then the booking.
                    slot.reserveSlots(requestedCount);
                    availabilityRepository.save(slot);

                    Booking saved = bookingRepository.save(booking);

                    // Every verified submission now belongs to this booking.
                    pool.forEach(s -> {
                        s.setRelatedBookingId(saved.getId());
                        s.setRelatedBookingReference(bookingReference);
                    });
                    paymentSubmissionRepository.saveAll(pool);

                    enquiry.setBookingReference(bookingReference);
                    enquiry.setTravelStartDate(slot.getDate());
                    enquiry.setTravelEndDate(slot.getReturnDate());
                    enquiry.setStatus(TourEnquiryStatus.CONVERTED);
                    enquiryRepository.save(enquiry);

                    activityService.log(
                            enquiry, ActorType.ADMIN, adminId, ActivityAction.BOOKING_CREATED, null, null,
                            "Booking " + bookingReference + " created from " + pool.size()
                                    + " verified payment(s), total " + paid + " " + quote.getCurrency());

                    return new Created(saved, enquiry, tour, slot);
                }))
                .subscribeOn(Schedulers.boundedElastic())
                .onErrorResume(OptimisticLockingFailureException.class, e -> {
                    log.warn("Concurrent booking conflict: {}", e.getMessage());
                    return Mono.error(new CustomException(HttpStatus.CONFLICT,
                            "This was just changed by someone else. Refresh and try again."));
                })
                .onErrorResume(IllegalStateException.class, e ->
                        Mono.error(new CustomException(HttpStatus.CONFLICT, e.getMessage())))
                .flatMap(created ->
                        // The booking is committed; an email failure must not make it look failed.
                        notificationService.sendBookingConfirmedWithItinerary(
                                        created.enquiry(), created.booking(), created.tour(),
                                        req.pickupLocation(), req.pickupTime())
                                .onErrorResume(e -> {
                                    log.error("Booking {} created but confirmation email failed: {}",
                                            created.booking().getBookingReference(), e.getMessage());
                                    return Mono.empty();
                                })
                                .thenReturn(created))
                .map(created -> new BookingCreatedResponse(
                        created.booking().getId(), created.booking().getBookingReference(),
                        created.tour().getName(), created.slot().getDate(), created.slot().getReturnDate(),
                        req.pickupLocation(), req.pickupTime(),
                        created.booking().getTotalPrice(), created.booking().getCurrency()));
    }
}