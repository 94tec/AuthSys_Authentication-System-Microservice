package com.techStack.authSys.payment.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Getter
@Setter
@Configuration
@ConfigurationProperties(prefix = "mpesa")
public class MpesaConfig {
    @ConfigurationProperties(prefix = "company.payment")
    public record CompanyPaymentDetails(
            String mpesaPaybill, String mpesaAccount, String bankName,
            String bankAccountNumber, String bankAccountName,
            String bankBranch, String bankSwift) {}

    @ConfigurationProperties(prefix = "company.profile")
    public record CompanyProfile(String address, String phone, String kraPin, String email) {}
}
