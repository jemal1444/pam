package com.bank.security.pam.api;
import org.springframework.web.bind.annotation.*;
import java.util.Map;
@RestController
@RequestMapping("/api/v1")
public class HealthController {
  @GetMapping("/health")
  public Map<String,Object> health() { return Map.of("status","UP","service","bank-pam-api"); }
}
