# Technical Architecture (Java 17 LTS)

## Design Constraints

- **No required network connection** — all monitoring, detection, scoring, and quarantine operate 100% offline.
- **Low CPU and memory footprint** — pure Java 17 LTS standard library with zero heavy framework dependencies.
- **Least-privilege & safe defaults** — operates cleanly in user-space; avoids destructive deletion by default and preserves recovery metadata.
- **All actions logged and reversible** — append-only local event logs and reversible quarantine vault.

---

## Layered Architecture

```
+-------------------------------------------------------------------+
|                     5. Interface Layer                            |
|   Ective Alert (Notifications)  |  Ective Dashboard (Web UI/API)  |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     4. Response Layer (Ective Shield)             |
|   Policy Gate  |  Reversible Quarantine Vault  |  Restore Engine  |
+---------------------------------^---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     3. Local AI Layer (Ective Brain)              |
|   Plain-Language Explainer  |  Risk Scorer  |  Local LLM Hook     |
+---------------------------------^---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     2. Detection Layer (Ective Core)              |
|   SHA-256 Signatures  |  YARA-style Patterns  |  Entropy/Heuristics|
+---------------------------------^---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     1. Sensor Layer (Ective Watch)                |
|   File WatchService  |  ProcessHandle Monitor  |  Burst Detector  |
+-------------------------------------------------------------------+
                                  |
+---------------------------------v---------------------------------+
|                     Local Persistence (No Cloud)                  |
|   LocalAuditStore (.ective/events.jsonl, quarantine/, policy)     |
+-------------------------------------------------------------------+
```

---

## Module Mapping (`src/com/ective/...`)

| Package | Ective Module | Responsibilities |
|---|---|---|
| `com.ective.model` | Shared Domain | `SecurityEvent`, `QuarantineRecord`, `SecurityPolicy`, `ThreatSeverity`, `ActionDecision` |
| `com.ective.storage` | Local Store | Thread-safe local persistence in `.ective/` (events log, quarantine index, user policy) |
| `com.ective.watch` | **Ective Watch** | `FileSurveillanceService` (`WatchService`), `ProcessMonitor` (`ProcessHandle`), `RansomwareBehaviorDetector` |
| `com.ective.core` | **Ective Core** | `HashUtil` (SHA-256 & Shannon entropy), `SignatureDatabase`, `HeuristicAnalyzer`, `DetectionEngine` |
| `com.ective.brain` | **Ective Brain** | `LocalBrainAdvisor`, `RuleGuidedLocalBrain` (offline reasoning + optional localhost LLM bridge) |
| `com.ective.shield` | **Ective Shield** | `QuarantineManager` (safe isolation, `.quarantine` payload + metadata, full byte-exact restore) |
| `com.ective.alert` | **Ective Alert** | `AlertManager` (alert formatting, deduplication, pending user-decision queue) |
| `com.ective.agent` | Orchestrator | `EctiveAgent` implementing the 6-stage pipeline: Observe -> Analyze -> Detect -> Reason -> Respond -> Recover |
| `com.ective.dashboard` | **Ective Dashboard** | Localhost-only (`127.0.0.1`) HTTP server exposing JSON API + static `ui/` assets |

---

## Six-Stage Pipeline Data Flow

1. **Observe (`Ective Watch`)** — file creation/modification events, manual scans, or process snapshots are captured.
2. **Analyze (`Ective Core`)** — compute SHA-256 hash, file size, extension patterns, Shannon entropy, and inspect file header/content.
3. **Detect (`Ective Core`)** — evaluate known malware signatures, YARA-style rule patterns, heuristic indicators, and ransomware burst rates.
4. **Reason (`Ective Brain`)** — synthesize findings into a 0–100 risk score, severity tier, recommended action, and plain-language explanation.
5. **Respond (`Ective Shield` & `Ective Alert`)** — apply `SecurityPolicy`:
   - `riskScore < notifyThreshold` -> **Allow & Log**
   - `notifyThreshold <= riskScore < autoContainThreshold` -> **Notify User** (queued for User Decision)
   - `riskScore >= autoContainThreshold` (or confirmed signature match when auto-contain is enabled) -> **Containment**
6. **Recover (`Ective Shield`)** — move contained file into `.ective/quarantine/`, write recovery metadata, and allow 1-click restoration to its original path.

---

## Security & Isolation Notes

- The local dashboard HTTP server binds strictly to `127.0.0.1` (loopback only), never `0.0.0.0`.
- Optional local LLM integration (`RuleGuidedLocalBrain` -> `LocalLlmBridge`) is disabled by default and, when enabled by the user, talks strictly to a user-configured loopback address (`127.0.0.1` / `localhost`).
- JSON parsing and serialization are self-contained with strict escaping to avoid external parser dependencies or injection risks.
