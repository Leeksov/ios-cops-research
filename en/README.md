# Binary Analysis — English

Static reverse-engineering analysis of a Unity/il2cpp iOS binary.

## Contents

| File | Topic |
|---|---|
| [01_binary_overview.md](01_binary_overview.md) | SDK map, imports, global flags |
| [02_antidebug.md](02_antidebug.md) | Anti-debugger techniques |
| [03_jailbreak.md](03_jailbreak.md) | Jailbreak detection — all paths and methods |
| [04_integrity.md](04_integrity.md) | FairPlay DRM + App Attest |
| [05_hooks.md](05_hooks.md) | Hook/injection detection |
| [06_stealth.md](06_stealth.md) | Stealth techniques |
| [07_sideload.md](07_sideload.md) | Sideload / build-type detection |

## Detection Layers at a Glance

```
┌─────────────────────────────────────────────────────────────────┐
│                         BINARY                                  │
│                                                                 │
│  [Anti-Debug]                                                   │
│    ├── Unity:      sysctl P_TRACED  → sub_311EC                 │
│    └── AdMob:      Mach exc ports   → gadds_fmep                │
│                                                                 │
│  [Jailbreak]                                                    │
│    ├── AdMob:      RC4 path list (26 paths) → gadjs_gjbs        │
│    ├── AdMob:      debugserver path         → sub_23D804        │
│    ├── IronSource: plain fopen (26 paths)   → sub_B3B8          │
│    └── App(Swift): fileExists + write test  → sub_B41700        │
│                                                                 │
│  [Integrity]                                                    │
│    ├── App:        FairPlay cryptid check   → sub_18AC88        │
│    └── App(Swift): DeviceCheck App Attest   → sub_46080+        │
│                                                                 │
│  [Hooks]                                                        │
│    ├── Mintegral:  GOT scan (dyld callback) → _mtg_t_s          │
│    └── il2cpp:     objc_setHook_getClass    → sub_1E98E44       │
│                                                                 │
│  [Stealth]                                                      │
│    └── il2cpp:     dlsym+fopen iOS version  → sub_1E989F4       │
│                                                                 │
│  [Sideload]                                                     │
│    ├── Mintegral:  mobileprovision presence → MTGDeviceHandler  │
│    ├── IronSource: SC_Info + FairPlay       → +[APMAEU isFAS]  │
│    ├── IronSource: full profile parser      → sub_16FA204       │
│    └── AdMob:      get-task-allow byte scan → GADCrashReporter  │
└─────────────────────────────────────────────────────────────────┘
```
