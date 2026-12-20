package com.security.jwt.models.request;

import com.security.jwt.models.auth.Role;

import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AdminUpdateRoleRequest {
    @NotNull(message = "Role is required")
    private Role role;
}
