package com.techStack.authSys.tour.notification;

import com.techStack.authSys.booking.models.Booking;
import com.techStack.authSys.payment.models.PaymentSubmission;
import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.Tour;
import com.techStack.authSys.tour.models.TourEnquiry;
import reactor.core.publisher.Mono;

import java.math.BigDecimal;
import java.time.LocalTime;

/**
 * tourName is always passed explicitly: enquiry.getTour() is LAZY and the
 * caller's transaction is closed by the time a notification fires, so the
 * name must be snapshotted before the call site returns.
 *
 * Implementations never fail the caller: delivery errors are logged, not thrown.
 */
public interface EnquiryNotificationService {

    // Enquiry received
    Mono<Void> sendLeadNotification(TourEnquiry enquiry, String tourName);
    Mono<Void> sendAutoReply(TourEnquiry enquiry, String tourName);

    // Quote
    Mono<Void> sendQuoteReady(EnquiryQuote quote, String tourName);
    Mono<Void> sendQuoteAcceptedPaymentInstructions(EnquiryQuote quote, String tourName);

    // Payments (submission.getQuote() must already be initialised: read inside the transaction)
    Mono<Void> sendPaymentSubmittedAdminAlert(PaymentSubmission submission, TourEnquiry enquiry, String tourName, boolean isBalancePayment);
    Mono<Void> sendPaymentVerifiedCustomerNotice(TourEnquiry enquiry, String tourName, PaymentSubmission submission);
    Mono<Void> sendBalancePaymentConfirmed(TourEnquiry enquiry, String tourName, PaymentSubmission submission, String bookingReference, BigDecimal remainingBalance);

    // Booking
    Mono<Void> sendBookingConfirmedWithItinerary(TourEnquiry enquiry, Booking booking, Tour tour, String pickupLocation, LocalTime pickupTime);
    Mono<Void> sendBookingConfirmed(Booking booking);

    // Closing the loop
    Mono<Void> sendFollowUpClosed(TourEnquiry enquiry, String tourName);
    Mono<Void> sendAppreciationNote(TourEnquiry enquiry, String tourName);
}