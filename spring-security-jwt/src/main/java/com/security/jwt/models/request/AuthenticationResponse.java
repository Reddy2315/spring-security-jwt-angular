package com.security.jwt.models.request;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Non-sensitive authentication metadata returned after login, registration, or refresh.
 * Both access and refresh tokens are delivered strictly via HttpOnly Set-Cookie headers.
 */
@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class AuthenticationResponse {
    private String name;
    private String role;

    @JsonProperty("expires_in")
    private Long expiresIn;
}
