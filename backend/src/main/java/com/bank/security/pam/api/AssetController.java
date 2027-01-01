package com.bank.security.pam.api;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api/v1/assets")
public class AssetController {
  public record AssetRequest(@NotBlank String name, @NotBlank String hostname,
    @NotBlank @Pattern(regexp="SSH|RDP|HTTPS|POSTGRES|MYSQL|KUBERNETES") String protocol,
    @NotBlank String environment, @NotBlank String criticality) {}
  public record Asset(UUID id, String name, String hostname, String protocol, String environment, String criticality) {}
  private final Map<UUID,Asset> assets = new ConcurrentHashMap<>();

  @GetMapping
  @PreAuthorize("hasAnyAuthority('SCOPE_pam.read','ROLE_PAM_ADMIN','ROLE_PAM_AUDITOR')")
  public Collection<Asset> list() { return List.copyOf(assets.values()); }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  @PreAuthorize("hasAuthority('ROLE_PAM_ASSET_ADMIN')")
  public Asset create(@Valid @RequestBody AssetRequest request) {
    UUID id = UUID.randomUUID();
    Asset a = new Asset(id, request.name(), request.hostname(), request.protocol(), request.environment(), request.criticality());
    assets.put(id,a); return a;
  }

  @GetMapping("/{id}")
  @PreAuthorize("hasAnyAuthority('SCOPE_pam.read','ROLE_PAM_ADMIN','ROLE_PAM_AUDITOR')")
  public Asset get(@PathVariable UUID id) {
    Asset a = assets.get(id);
    if (a == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    return a;
  }
}
