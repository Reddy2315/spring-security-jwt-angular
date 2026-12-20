package com.security.jwt.repository;

import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import com.security.jwt.models.auth.Role;
import com.security.jwt.models.auth.User;

public interface UserRepository extends JpaRepository<User, Integer> {
    Optional<User> findByUsername(String username);
    boolean existsUserByUsername(String username);
    List<User> findByRole(Role role);
    long countByRole(Role role);
    Page<User> findByUsernameContainingIgnoreCase(String username, Pageable pageable);
    Page<User> findByRole(Role role, Pageable pageable);
    Page<User> findByUsernameContainingIgnoreCaseAndRole(String username, Role role, Pageable pageable);
}