package com.techStack.authSys.authorization.controller;

import com.techStack.authSys.authorization.service.UserAccessService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.List;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class UserAccessController {

    private final UserAccessService service;

    @GetMapping("/access/my-permissions")
    @PreAuthorize("isAuthenticated()")
    public Mono<UserAccessService.UserAccess> myPermissions(Authentication auth) {
        List<String> tokenRoles = auth.getAuthorities().stream()
                .map(a -> a.getAuthority())
                .filter(a -> a.startsWith("ROLE_"))
                .toList();
        return service.getAccess(auth.getName(), tokenRoles);
    }

    public Mono<UserAccessService.UserAccess> forUser(@PathVariable String userId) {
        return service.getAccess(userId, List.of());
    }
}