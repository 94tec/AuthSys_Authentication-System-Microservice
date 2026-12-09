package com.techStack.authSys.tour.services;

import com.techStack.authSys.tour.exception.QuoteStatusException;
import com.techStack.authSys.tour.models.EnquiryQuote;
import com.techStack.authSys.tour.models.QuoteStatus;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Central guard for quote status transitions.
 *
 * Every assertCan*() method must be called BEFORE the quote's status is
 * mutated. Calling one after the change checks the new status against the
 * old rules and always fails.
 */
@Slf4j
@Component
public class QuoteStatusTransitions {

    /** A quote can only be sent while it is still a draft. */
    public void assertCanSend(EnquiryQuote quote) {
        assertStatus(quote, Set.of(QuoteStatus.DRAFT), "send");
    }

    /** A customer can only accept a quote that has been sent. */
    public void assertCanAccept(EnquiryQuote quote) {
        assertStatus(quote, Set.of(QuoteStatus.SENT), "accept");
    }

    /** A customer can only decline a quote that has been sent. */
    public void assertCanReject(EnquiryQuote quote) {
        assertStatus(quote, Set.of(QuoteStatus.SENT), "reject");
    }

    /** Staff can cancel a draft, or a sent quote that has not been accepted. */
    public void assertCanCancel(EnquiryQuote quote) {
        assertStatus(quote, Set.of(QuoteStatus.DRAFT, QuoteStatus.SENT), "cancel");
    }

    /** Alias of assertCanCancel, kept so callers of either name compile. */
    public void assertCanWithdraw(EnquiryQuote quote) {
        assertCanCancel(quote);
    }

    /** The nightly sweep can expire quotes that were sent but never answered. */
    public void assertCanExpire(EnquiryQuote quote) {
        assertStatus(quote, Set.of(QuoteStatus.SENT), "expire");
    }

    private void assertStatus(EnquiryQuote quote, Set<QuoteStatus> allowed, String action) {
        if (quote == null) {
            log.warn("Attempted to {} a null quote. Allowed={}", action, allowed);
            throw new QuoteStatusException(null, null, allowed, action);
        }

        QuoteStatus current = quote.getStatus();

        if (current == null) {
            log.warn("Quote {} has null status. Action={}, Allowed={}", quote.getId(), action, allowed);
            throw new QuoteStatusException(quote.getId(), null, allowed, action);
        }

        if (!allowed.contains(current)) {
            log.warn("Invalid quote transition. Quote={}, Action={}, Current={}, Allowed={}",
                    quote.getId(), action, current, allowed);
            throw new QuoteStatusException(quote.getId(), current, allowed, action);
        }

        log.debug("Quote transition validated. Quote={}, Action={}, Status={}",
                quote.getId(), action, current);
    }
}