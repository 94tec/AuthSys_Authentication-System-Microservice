package com.techStack.authSys.payment.config;

import com.techStack.authSys.payment.service.MpesaService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.LazyInitializationExcludeFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The prod profile sets spring.main.lazy-initialization=true. Without this, MpesaConfig would
 * only be created (and validated) when the first customer pays, so a typo in a Render variable
 * would surface as a failed payment instead of a failed deploy.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaEagerStartup {

    @Bean
    static LazyInitializationExcludeFilter mpesaBeansAreEager() {
        return LazyInitializationExcludeFilter.forBeanTypes(MpesaConfig.class, MpesaService.class);
    }
}