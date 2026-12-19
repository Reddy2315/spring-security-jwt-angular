package com.security.jwt.repository;

import java.util.List;
import java.util.Optional;

import com.security.jwt.models.auth.Role;
import org.springframework.data.jpa.repository.JpaRepository;

import com.security.jwt.models.auth.User;


public interface  UserRepository extends JpaRepository<User,Integer> {
    Optional<User> findByUsername(String username);
    boolean existsUserByUsername(String username);
    List<User> findByRole(Role role);
}