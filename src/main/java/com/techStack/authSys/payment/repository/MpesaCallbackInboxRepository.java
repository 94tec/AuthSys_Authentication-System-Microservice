package com.techStack.authSys.payment.repository;

import com.techStack.authSys.payment.models.MpesaCallbackInbox;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MpesaCallbackInboxRepository extends JpaRepository<MpesaCallbackInbox, UUID> {

    List<MpesaCallbackInbox> findTop50ByStatusOrderByReceivedAtAsc(MpesaCallbackInbox.Status status);
}