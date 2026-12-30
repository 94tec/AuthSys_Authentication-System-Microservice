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

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class UserAccessController {

    private final UserAccessService service;

    @GetMapping("/access/my-permissions")
    @PreAuthorize("isAuthenticated()")
    public Mono<UserAccessService.UserAccess> me(Authentication auth) {
        return service.getAccess(auth.getName()); // must be the Firebase UID
    }

    @GetMapping("/admin/users/{userId}/permissions")
    @PreAuthorize("hasAnyRole('ADMIN','SUPER_ADMIN')")
    public Mono<UserAccessService.UserAccess> forUser(@PathVariable String userId) {
        return service.getAccess(userId);
    }
}