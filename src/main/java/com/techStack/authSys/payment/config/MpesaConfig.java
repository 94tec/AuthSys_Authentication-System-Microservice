
package com.techStack.authSys.payment.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "payments.mpesa")
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaConfig {

    /**
     * Daraja environment: sandbox or production.
     */
    private String environment = "sandbox";

    private String consumerKey;
    private String consumerSecret;
    private String shortcode;
    private String passkey;

    /**
     * Transaction type:
     * CustomerPayBillOnline or CustomerBuyGoodsOnline.
     */

    private String callbackSecret;
    private String transactionType = "CustomerPayBillOnline";

    private String callbackUrl;

    private String authUrl;
    private String stkPushUrl;
    private String stkQueryUrl;

    public boolean isProduction() {
        return "production".equalsIgnoreCase(environment);
    }
}