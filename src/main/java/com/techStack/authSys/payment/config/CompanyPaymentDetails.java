// payment/config/CompanyPaymentDetails.java
package com.techStack.authSys.payment.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "company.payment")
public record CompanyPaymentDetails(
        String mpesaPaybill, String mpesaAccount,
        String bankName, String bankAccountName, String bankAccountNumber,
        String bankBranch, String bankSwift) {}