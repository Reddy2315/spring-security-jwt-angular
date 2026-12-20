package com.security.jwt.dto;

import java.util.Map;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class AdminDashboardSummaryResponse {
    private long totalUsers;
    private Map<String, Long> roleCounts;
}
