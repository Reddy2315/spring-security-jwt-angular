package com.security.jwt.controllers;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/client")
@PreAuthorize("hasAnyRole('CLIENT', 'ADMIN')")
public class ClientController {

    @GetMapping
    @PreAuthorize("hasAnyRole('CLIENT', 'ADMIN') and hasAuthority('client:read')")
    public String get() {
        return "GET:: CLIENT CONTROLLER";
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('CLIENT', 'ADMIN') and hasAuthority('client:create')")
    public String post() {
        return "POST:: CLIENT CONTROLLER";
    }

    @PutMapping
    @PreAuthorize("hasAnyRole('CLIENT', 'ADMIN') and hasAuthority('client:update')")
    public String put() {
        return "PUT:: CLIENT CONTROLLER";
    }

    @DeleteMapping
    @PreAuthorize("hasAnyRole('CLIENT', 'ADMIN') and hasAuthority('client:delete')")
    public String delete() {
        return "DELETE:: CLIENT CONTROLLER";
    }
}
