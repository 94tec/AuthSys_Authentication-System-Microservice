
package com.techStack.authSys.payment.models;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum PaymentMethod {

    MPESA("M-Pesa"),
    BANK_TRANSFER("Bank Transfer"),
    PAYBILL("Paybill"),
    CASH("Cash");

    private final String displayName;

    public boolean requiresOnlineProcessing() {
        return this == MPESA;
    }
}