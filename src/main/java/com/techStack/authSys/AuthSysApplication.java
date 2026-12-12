package com.techStack.authSys;


import com.techStack.authSys.config.core.AppConfigProperties;
import com.techStack.authSys.config.security.JwtConfig;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import com.google.cloud.spring.data.firestore.repository.config.EnableReactiveFirestoreRepositories;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.FilterType;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableAsync;

import com.techStack.authSys.payment.config.CompanyPaymentDetails;
import com.techStack.authSys.payment.config.CompanyProfile;

import java.time.Clock;

@SpringBootApplication
// Scan all packages but limit mapping by interface inheritance targets strictly
@EnableJpaRepositories(
		basePackages = "com.techStack.authSys",
		includeFilters = @org.springframework.context.annotation.ComponentScan.Filter(
				type = FilterType.ASSIGNABLE_TYPE,
				classes = org.springframework.data.jpa.repository.JpaRepository.class
		)
)
@EnableReactiveFirestoreRepositories(
		basePackages = "com.techStack.authSys",
		includeFilters = @org.springframework.context.annotation.ComponentScan.Filter(
				type = FilterType.ASSIGNABLE_TYPE,
				classes = com.google.cloud.spring.data.firestore.FirestoreReactiveRepository.class
		)
)
@ConfigurationPropertiesScan("com.techStack.authSys.config")
@EnableConfigurationProperties({AppConfigProperties.class, JwtConfig.class, CompanyPaymentDetails.class, CompanyProfile.class})
@EnableAsync
@EnableCaching
public class AuthSysApplication {

	public static void main(String[] args) {
		SpringApplication.run(AuthSysApplication.class, args);
		System.out.println("AuthSys Application started successfully!");
	}

}
