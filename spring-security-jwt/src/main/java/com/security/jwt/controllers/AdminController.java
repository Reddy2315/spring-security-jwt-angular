package com.security.jwt.controllers;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.security.jwt.dto.AdminDashboardSummaryResponse;
import com.security.jwt.dto.PagedResponse;
import com.security.jwt.dto.UserResponse;
import com.security.jwt.models.auth.Role;
import com.security.jwt.models.request.AdminCreateUserRequest;
import com.security.jwt.models.request.AdminUpdateRoleRequest;
import com.security.jwt.services.UserService;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
@RequiredArgsConstructor
public class AdminController {

    private final UserService userService;

    @GetMapping
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:read')")
    public String get() {
        return "GET:: admin controller";
    }

    @PostMapping
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:create')")
    public String post() {
        return "POST:: ADMIN CONTROLLER";
    }

    @GetMapping("/dashboard/summary")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:read')")
    public ResponseEntity<AdminDashboardSummaryResponse> getDashboardSummary() {
        return ResponseEntity.ok(userService.getDashboardSummary());
    }

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:read')")
    public ResponseEntity<PagedResponse<UserResponse>> getUsers(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) Role role,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size) {
        return ResponseEntity.ok(userService.getUsersPage(search, role, page, size));
    }

    @GetMapping("/users/{id}")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:read')")
    public ResponseEntity<UserResponse> getUserById(@PathVariable Integer id) {
        return ResponseEntity.ok(userService.getUserById(id));
    }

    @PostMapping("/users")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:create')")
    public ResponseEntity<UserResponse> createUser(@Valid @RequestBody AdminCreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(userService.createUser(request));
    }

    @PutMapping("/users/{id}/role")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:update')")
    public ResponseEntity<UserResponse> updateUserRole(
            @PathVariable Integer id,
            @Valid @RequestBody AdminUpdateRoleRequest request,
            Authentication authentication) {
        return ResponseEntity.ok(userService.updateUserRole(id, request.getRole(), authentication.getName()));
    }

    @DeleteMapping("/users/{id}")
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:delete')")
    public ResponseEntity<Void> deleteUser(@PathVariable Integer id, Authentication authentication) {
        userService.deleteUser(id, authentication.getName());
        return ResponseEntity.noContent().build();
    }

    @PutMapping
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:update')")
    public String put() {
        return "PUT:: ADMIN CONTROLLER";
    }

    @DeleteMapping
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('admin:delete')")
    public String delete() {
        return "DELETE:: ADMIN CONTROLLER";
    }
}
