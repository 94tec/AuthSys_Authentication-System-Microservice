// payment/config/CompanyProfile.java
package com.techStack.authSys.payment.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "company.profile")
public record CompanyProfile(String address, String phone, String kraPin, String email) {}