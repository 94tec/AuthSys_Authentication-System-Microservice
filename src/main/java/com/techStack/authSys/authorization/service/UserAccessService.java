package com.techStack.authSys.authorization.service;

import com.techStack.authSys.authorization.models.Roles;
import com.techStack.authSys.authorization.repository.FirestoreUserPermissionsRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.*;

@Service
@RequiredArgsConstructor
public class UserAccessService {

    private final FirestoreUserPermissionsRepository userPermissionsRepository;
    private final PermissionService permissionService;

    public record UserAccess(String id, List<String> roles, List<String> permissions) {}

    public Mono<UserAccess> getAccess(String userId) {
        return userPermissionsRepository.findByFirebaseUid(userId)
                .switchIfEmpty(Mono.error(new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "No permissions record for user")))
                .publishOn(Schedulers.boundedElastic()) // role lookups below block
                .map(userPerms -> {
                    List<String> roles = userPerms.getRoles().stream()
                            .map(String::valueOf).toList();

                    Set<String> permissions = new TreeSet<>();
                    roles.forEach(name -> Roles.fromName(name).ifPresent(role ->
                            permissions.addAll(
                                    permissionService.getEffectivePermissionsForRole(role))));

                    permissions.addAll(userPerms.getGrants());
                    permissions.removeAll(userPerms.getDenials()); // denials win

                    return new UserAccess(userId, roles, List.copyOf(permissions));
                });
    }
}