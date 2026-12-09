package com.techStack.authSys.tour.models;

public enum QuoteStatus {
    DRAFT,
    SENT,
    ACCEPTED,
    DECLINED,    // customer said no
    EXPIRED,     // validity date passed (nightly sweep)
    SUPERSEDED,  // a newer quote was sent for the same enquiry
    WITHDRAWN    // staff pulled it back
}