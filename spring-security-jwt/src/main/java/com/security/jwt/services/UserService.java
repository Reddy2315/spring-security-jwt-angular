package com.security.jwt.services;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.dto.AdminDashboardSummaryResponse;
import com.security.jwt.dto.PagedResponse;
import com.security.jwt.dto.UserResponse;
import com.security.jwt.exception.DuplicateUsernameException;
import com.security.jwt.exception.UserNotFoundException;
import com.security.jwt.models.auth.Role;
import com.security.jwt.models.auth.User;
import com.security.jwt.models.request.AdminCreateUserRequest;
import com.security.jwt.repository.TokenRepository;
import com.security.jwt.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class UserService {

    private static final int MAX_PAGE_SIZE = 100;

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional(readOnly = true)
    public List<UserResponse> getAll() {
        return userRepository.findAll(Sort.by(Sort.Direction.ASC, "id")).stream()
                .map(this::convertToResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public PagedResponse<UserResponse> getUsersPage(String search, Role role, int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.ASC, "id"));

        String trimmedSearch = search == null ? "" : search.trim();
        Page<User> result;
        if (!trimmedSearch.isEmpty() && role != null) {
            result = userRepository.findByUsernameContainingIgnoreCaseAndRole(trimmedSearch, role, pageable);
        } else if (!trimmedSearch.isEmpty()) {
            result = userRepository.findByUsernameContainingIgnoreCase(trimmedSearch, pageable);
        } else if (role != null) {
            result = userRepository.findByRole(role, pageable);
        } else {
            result = userRepository.findAll(pageable);
        }

        return PagedResponse.<UserResponse>builder()
                .content(result.getContent().stream().map(this::convertToResponse).toList())
                .page(result.getNumber())
                .size(result.getSize())
                .totalElements(result.getTotalElements())
                .totalPages(result.getTotalPages())
                .build();
    }

    @Transactional(readOnly = true)
    public UserResponse getUserById(Integer id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new UserNotFoundException("User not found"));
        return convertToResponse(user);
    }

    @Transactional(readOnly = true)
    public AdminDashboardSummaryResponse getDashboardSummary() {
        Map<String, Long> roleCounts = new LinkedHashMap<>();
        for (Role role : Role.values()) {
            roleCounts.put(role.name(), userRepository.countByRole(role));
        }
        return AdminDashboardSummaryResponse.builder()
                .totalUsers(userRepository.count())
                .roleCounts(roleCounts)
                .build();
    }

    @Transactional
    public UserResponse createUser(AdminCreateUserRequest request) {
        String normalizedUsername = request.getUsername().trim();
        if (userRepository.existsUserByUsername(normalizedUsername)) {
            throw new DuplicateUsernameException("Username is already taken");
        }
        User user = User.builder()
                .username(normalizedUsername)
                .password(passwordEncoder.encode(request.getPassword()))
                .role(request.getRole())
                .build();
        return convertToResponse(userRepository.saveAndFlush(user));
    }

    @Transactional
    public UserResponse updateUserRole(Integer id, Role newRole, String actorUsername) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new UserNotFoundException("User not found"));
        if (user.getUsername().equals(actorUsername) && newRole != Role.ADMIN) {
            throw new IllegalArgumentException("You cannot remove your own ADMIN role");
        }
        if (user.getRole() != newRole) {
            user.setRole(newRole);
            userRepository.saveAndFlush(user);
            // Revoke existing tokens so role changes take effect immediately on next request/refresh.
            tokenRepository.revokeAllUserTokens(user.getId(), Instant.now());
        }
        return convertToResponse(user);
    }

    @Transactional
    public void deleteUser(Integer id, String actorUsername) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new UserNotFoundException("User not found"));
        if (user.getUsername().equals(actorUsername)) {
            throw new IllegalArgumentException("You cannot delete your own account");
        }
        tokenRepository.deleteAllByUserId(user.getId());
        userRepository.delete(user);
    }

    private UserResponse convertToResponse(User user) {
        return UserResponse.builder()
                .id(user.getId())
                .username(user.getUsername())
                .role(user.getRole().name())
                .build();
    }
}
