# Ective AI Roadmap

## Phase 1 — Foundation (`Ective Core` + `Ective Shield`)
- [x] Continuous file and folder monitoring (`WatchService` + recursive registration)
- [x] Signature, SHA-256 hash, and YARA-style pattern detection
- [x] Safe reversible quarantine vault and restore metadata

## Phase 2 — Behavior (`Ective Watch`)
- [x] Live process monitoring (`ProcessHandle` inspection for suspicious spawn paths/commands)
- [x] Ransomware-like rapid file modification / high-entropy burst detection
- [x] Heuristic detection for double extensions, persistence indicators, and suspicious scripts

## Phase 3 — Local AI (`Ective Brain`)
- [x] Local reasoning engine (`LocalBrainAdvisor` + `RuleGuidedLocalBrain`)
- [x] Plain-language explanations for every flagged item
- [x] Unified 0–100 risk scoring & optional local LLM bridge hook (loopback-only)

## Phase 4 — Experience (`Ective Alert` + `Ective Dashboard`)
- [x] Dark-first **Ective Dashboard** (`#0A0A0F` / `#0047FF` / `#C6FF00`)
- [x] User-defined security policies (thresholds, watched paths, auto-containment toggle)
- [x] Context-aware alerts with interactive Allow / Quarantine user decisions and 1-click Quarantine Restore

## Phase 5 — Expansion (Future)
- [ ] **Ective Mobile** — Android companion app
- [ ] Cross-device local-first status sync (opt-in, peer-to-peer / encrypted)
- [ ] Native OS kernel/ETW sensor adapters and signed desktop installers
