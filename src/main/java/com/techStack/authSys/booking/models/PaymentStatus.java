
package com.techStack.authSys.booking.models;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum PaymentStatus {

    UNPAID("No payment has been received"),
    PARTIALLY_PAID("A partial payment has been received"),
    PAID("The booking has been fully paid"),
    REFUNDED("The booking payment has been refunded");

    private final String description;
}
