package com.techStack.authSys.payment.controller;

import com.techStack.authSys.payment.config.CompanyPaymentDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Where customers learn how to pay. The values come from server configuration
 * only, so the website, the quote PDF and the emails can never disagree, and a
 * change is an environment edit rather than a redeploy.
 *
 * Needs the rule  .pathMatchers("/api/me/**").authenticated()  in SecurityConfig.
 */
@RestController
@RequestMapping("/api/me/payment-details")
@RequiredArgsConstructor
public class MyPaymentDetailsController {

    private final CompanyPaymentDetails details;

    @GetMapping
    public Mono<ResponseEntity<CompanyPaymentDetails>> get() {
        return Mono.just(ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(details));
    }
}

/*
 * ---- CompanyPaymentDetails.java.java (skip if you already created it) ----
 *
 * package com.techStack.authSys.payment.config;
 *
 * import org.springframework.boot.context.properties.ConfigurationProperties;
 *
 * @ConfigurationProperties(prefix = "company.payment")
 * public record CompanyPaymentDetails.java(
 *         String mpesaPaybill, String mpesaAccount,
 *         String bankName, String bankAccountName, String bankAccountNumber,
 *         String bankBranch, String bankSwift) {}
 *
 * Enable with @ConfigurationPropertiesScan on the application class, and set
 * the values per environment, for example:
 *
 *   company.payment.mpesa-paybill=${PAYBILL_NUMBER}
 *   company.payment.mpesa-account=${PAYBILL_ACCOUNT}
 *   company.payment.bank-name=${BANK_NAME}
 *   ...
 */