package com.techStack.authSys.authorization.service;

import com.techStack.authSys.authorization.models.Roles;
import com.techStack.authSys.authorization.repository.FirestoreUserPermissionsRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class UserAccessService {

    private final FirestoreUserPermissionsRepository userPermissionsRepository;
    private final PermissionService permissionService;

    public record UserAccess(String id, List<String> roles, List<String> permissions) {}

    private record Source(Collection<?> roles, Collection<String> grants, Collection<String> denials) {}

    public Mono<UserAccess> getAccess(String userId, List<String> fallbackRoles) {
        return userPermissionsRepository.findByFirebaseUid(userId)
                .map(p -> new Source(p.getRoles(), p.getGrants(), p.getDenials()))
                .switchIfEmpty(Mono.fromSupplier(() -> {
                    log.warn("No permissions record for '{}', using token roles {}", userId, fallbackRoles);
                    return new Source(fallbackRoles, List.of(), List.of());
                }))
                .publishOn(Schedulers.boundedElastic()) // role lookups below block
                .map(source -> {
                    List<String> roles = source.roles().stream()
                            .map(r -> String.valueOf(r).replaceFirst("^ROLE_", ""))
                            .distinct()
                            .toList();

                    Set<String> permissions = new TreeSet<>();
                    roles.forEach(name -> Roles.fromName(name).ifPresent(role ->
                            permissions.addAll(permissionService.getEffectivePermissionsForRole(role))));

                    permissions.addAll(source.grants());
                    permissions.removeAll(source.denials()); // denials win

                    return new UserAccess(userId, roles, List.copyOf(permissions));
                });
    }
}