package com.bank.security.pam.api;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api/v1/access-requests")
public class AccessRequestController {
  public record NewRequest(@NotNull UUID assetId, @NotBlank String justification,
      @NotBlank String ticketReference, @Min(5) @Max(240) int requestedMinutes,
      @NotBlank String accessLevel) {}
  public record Decision(@NotBlank String decision, @NotBlank String comment) {}
  public record RequestRecord(UUID id, UUID assetId, String requester, String justification,
      String ticketReference, int requestedMinutes, String accessLevel, String status,
      String approver, Instant createdAt, Instant expiresAt) {}
  private final Map<UUID,RequestRecord> requests = new ConcurrentHashMap<>();

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('ROLE_PAM_USER')")
  public RequestRecord create(@Valid @RequestBody NewRequest body,
      @org.springframework.security.core.annotation.AuthenticationPrincipal org.springframework.security.oauth2.jwt.Jwt jwt) {
    String requester = jwt.getSubject();
    UUID id = UUID.randomUUID();
    RequestRecord r = new RequestRecord(id, body.assetId(), requester, body.justification(),
      body.ticketReference(), body.requestedMinutes(), body.accessLevel(), "PENDING",
      null, Instant.now(), null);
    requests.put(id,r); return r;
  }

  @GetMapping
  @PreAuthorize("hasAnyAuthority('ROLE_PAM_USER','ROLE_PAM_APPROVER','ROLE_PAM_ADMIN','ROLE_PAM_AUDITOR')")
  public Collection<RequestRecord> list() { return List.copyOf(requests.values()); }

  @PostMapping("/{id}/decision")
  @PreAuthorize("hasAuthority('ROLE_PAM_APPROVER')")
  public RequestRecord decide(@PathVariable UUID id, @Valid @RequestBody Decision body,
      @org.springframework.security.core.annotation.AuthenticationPrincipal org.springframework.security.oauth2.jwt.Jwt jwt) {
    RequestRecord old = requests.get(id);
    if (old == null) throw new org.springframework.web.server.ResponseStatusException(HttpStatus.NOT_FOUND);
    String approver = jwt.getSubject();
    if (old.requester().equals(approver)) throw new org.springframework.web.server.ResponseStatusException(HttpStatus.FORBIDDEN, "Self-approval prohibited");
    if (!old.status().equals("PENDING")) throw new org.springframework.web.server.ResponseStatusException(HttpStatus.CONFLICT, "Request already decided");
    if (!Set.of("APPROVE","REJECT").contains(body.decision())) throw new org.springframework.web.server.ResponseStatusException(HttpStatus.BAD_REQUEST);
    Instant expiry = body.decision().equals("APPROVE") ? Instant.now().plusSeconds(old.requestedMinutes()*60L) : null;
    RequestRecord updated = new RequestRecord(old.id(),old.assetId(),old.requester(),old.justification(),
      old.ticketReference(),old.requestedMinutes(),old.accessLevel(),body.decision().equals("APPROVE")?"APPROVED":"REJECTED",
      approver,old.createdAt(),expiry);
    requests.put(id,updated); return updated;
  }
}
