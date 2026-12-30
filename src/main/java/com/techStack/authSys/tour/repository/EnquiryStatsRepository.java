package com.techStack.authSys.tour.repository;

import com.techStack.authSys.tour.dto.response.EnquiryStatRow;
import com.techStack.authSys.tour.models.TourEnquiry;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface EnquiryStatsRepository extends Repository<TourEnquiry, UUID> {

    @Query("""
            select new com.techStack.authSys.tour.dto.response.EnquiryStatRow(
                e.utmSource, e.referrer, t.name, e.status, count(e))
            from TourEnquiry e join e.tour t
            where e.deleted = false and e.createdDate >= :since
            group by e.utmSource, e.referrer, t.name, e.status
            """)
    List<EnquiryStatRow> summarise(@Param("since") Instant since);
}