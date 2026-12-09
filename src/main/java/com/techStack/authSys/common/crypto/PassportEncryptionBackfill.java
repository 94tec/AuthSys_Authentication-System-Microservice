package com.techStack.authSys.common.crypto;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * ONE-OFF: encrypts passport numbers that were stored in plaintext before the converter existed.
 *
 * Why JDBC and not JPA: Hibernate compares the plaintext attribute to itself, sees no change,
 * and would never write the encrypted value.
 *
 * Run once, AFTER payments/lifecycle SQL has widened the column to varchar(255):
 *   SPRING_PROFILES_ACTIVE=prod,encrypt-passports
 * then stop the app, remove the profile, and delete this class. Take a database backup first.
 */
@Slf4j
@Component
@Profile("encrypt-passports")
@RequiredArgsConstructor
public class PassportEncryptionBackfill implements ApplicationRunner {

    private final JdbcTemplate jdbc;
    private final EncryptedStringConverter converter;

    @Override
    public void run(ApplicationArguments args) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "select id, passport_number from booking_travelers "
                        + "where passport_number is not null and passport_number <> '' "
                        + "and passport_number not like 'enc:v1:%'");

        int done = 0;
        for (Map<String, Object> row : rows) {
            String plain = (String) row.get("passport_number");
            jdbc.update("update booking_travelers set passport_number = ? where id = ?",
                    converter.convertToDatabaseColumn(plain), row.get("id"));
            done++;
        }
        log.info("Passport encryption backfill finished: {} row(s) encrypted", done);
    }
}
