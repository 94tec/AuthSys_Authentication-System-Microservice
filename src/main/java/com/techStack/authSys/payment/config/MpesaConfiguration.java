package com.techStack.authSys.payment.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(MpesaConfig.class)
@ConditionalOnProperty(
        name = "payments.mpesa.enabled",
        havingValue = "true"
)
public class MpesaConfiguration {
    // The shared WebClient bean lives in config/web/WebClientConfig.
}