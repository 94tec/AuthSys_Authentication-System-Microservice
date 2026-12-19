package com.techStack.authSys.payment.config;

import jakarta.annotation.PostConstruct;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Daraja settings, bound from payments.mpesa.*  (see the property block in application.properties).
 *
 * When payments.mpesa.enabled=true every value below must be present and well-formed, otherwise the
 * app refuses to start with a message naming the property. MpesaEagerStartup makes sure this runs at
 * boot even though the prod profile uses lazy initialisation.
 */
@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "payments.mpesa")
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaConfig {

    /** Daraja's public test shortcode. It must never be used against production. */
    private static final String SANDBOX_SHORTCODE = "174379";

    /** Path MpesaCallbackController listens on. The callback URL must end with this + the secret. */
    private static final String CALLBACK_PATH = "/api/payments/mpesa/callback/";

    @NotBlank
    @Pattern(regexp = "sandbox|production", message = "must be 'sandbox' or 'production'")
    private String environment = "sandbox";

    @NotBlank private String consumerKey;
    @NotBlank private String consumerSecret;

    /** Paybill or Till number. Sandbox: 174379. */
    @NotBlank
    @Pattern(regexp = "\\d{5,7}", message = "must be 5 to 7 digits")
    private String shortcode;

    @NotBlank private String passkey;

    /** CustomerPayBillOnline for a Paybill, CustomerBuyGoodsOnline for a Till. */
    @NotBlank
    @Pattern(regexp = "CustomerPayBillOnline|CustomerBuyGoodsOnline",
            message = "must be CustomerPayBillOnline or CustomerBuyGoodsOnline")
    private String transactionType = "CustomerPayBillOnline";

    /** Secret path segment of the callback URL: openssl rand -hex 24. */
    @NotBlank
    @Size(min = 24, message = "must be at least 24 characters (use: openssl rand -hex 24)")
    private String callbackSecret;

    /** The full URL registered with Daraja, secret included. */
    @NotBlank
    @Pattern(regexp = "https://\\S+", message = "must be a public https URL")
    private String callbackUrl;

    @NotBlank @Pattern(regexp = "https://\\S+") private String authUrl;
    @NotBlank @Pattern(regexp = "https://\\S+") private String stkPushUrl;
    @NotBlank @Pattern(regexp = "https://\\S+") private String stkQueryUrl;

    public boolean isProduction() {
        return "production".equalsIgnoreCase(environment);
    }

    /** Catches the mistakes that bind fine but fail on the first real payment. */
    @PostConstruct
    void crossCheck() {
        boolean sandboxUrls = authUrl.contains("sandbox.")
                && stkPushUrl.contains("sandbox.")
                && stkQueryUrl.contains("sandbox.");
        boolean anySandboxUrl = authUrl.contains("sandbox.")
                || stkPushUrl.contains("sandbox.")
                || stkQueryUrl.contains("sandbox.");

        if (isProduction()) {
            if (anySandboxUrl) {
                throw new IllegalStateException(
                        "payments.mpesa.environment=production but a Daraja URL still points at sandbox.");
            }
            if (SANDBOX_SHORTCODE.equals(shortcode)) {
                throw new IllegalStateException(
                        "payments.mpesa.shortcode is the sandbox shortcode; production needs your own Paybill/Till.");
            }
            if (callbackUrl.contains("localhost") || callbackUrl.contains("ngrok")) {
                throw new IllegalStateException(
                        "payments.mpesa.callback-url must be your deployed host in production, not a tunnel.");
            }
        } else if (!sandboxUrls) {
            throw new IllegalStateException(
                    "payments.mpesa.environment=sandbox but a Daraja URL is not the sandbox host. "
                            + "Refusing to start so a sandbox setup cannot reach production.");
        }

        if (!callbackUrl.contains(CALLBACK_PATH) || !callbackUrl.endsWith("/" + callbackSecret)) {
            throw new IllegalStateException(
                    "payments.mpesa.callback-url must look like https://<host>" + CALLBACK_PATH
                            + "<callback-secret>. Safaricom's callbacks would otherwise be rejected.");
        }
    }
}