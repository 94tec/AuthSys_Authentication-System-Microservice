package com.techStack.authSys.tour.dto.response;

import com.techStack.authSys.tour.models.TourEnquiryStatus;

public record EnquiryStatRow(String utmSource, String referrer, String tour,
                             TourEnquiryStatus status, long total) {}