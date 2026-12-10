package com.techStack.authSys.payment.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techStack.authSys.payment.models.MpesaCallbackInbox;
import com.techStack.authSys.payment.repository.MpesaCallbackInboxRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/** Durably stores a raw callback. Nothing else happens on the request thread. */
@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "payments.mpesa.enabled", havingValue = "true")
public class MpesaCallbackInboxService {

    private final MpesaCallbackInboxRepository inboxRepository;
    private final ObjectMapper objectMapper;

    /** Completes only after the row is committed; the controller acknowledges Safaricom after this. */
    public Mono<Void> store(String rawPayload) {
        return Mono.fromRunnable(() -> {
                    MpesaCallbackFacts facts = MpesaCallbackFacts.parse(objectMapper, rawPayload);
                    inboxRepository.save(MpesaCallbackInbox.builder()
                            .checkoutRequestId(facts != null ? facts.checkoutRequestId() : null)
                            .payload(rawPayload)
                            .build());
                })
                .subscribeOn(Schedulers.boundedElastic())
                .then();
    }
}