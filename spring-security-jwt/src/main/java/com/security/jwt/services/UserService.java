package com.security.jwt.services;

import java.util.List;

import com.security.jwt.models.auth.Role;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.security.jwt.dto.UserResponse;
import com.security.jwt.exception.DuplicateUsernameException;
import com.security.jwt.models.auth.User;
import com.security.jwt.models.request.AdminCreateUserRequest;
import com.security.jwt.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional(readOnly = true)
    public List<UserResponse> getAll() {
        return userRepository.findAll().stream()
                .map(this::convertToResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<UserResponse> getAllUsers() {
        return userRepository.findByRole(Role.USER).stream()
                .map(this::convertToResponse)
                .toList();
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

    private UserResponse convertToResponse(User user) {
        return UserResponse.builder()
                .id(user.getId())
                .username(user.getUsername())
                .role(user.getRole().name())
                .build();
    }
}
