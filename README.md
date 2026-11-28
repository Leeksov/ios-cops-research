# ios-cops-research

Static reverse-engineering analysis of a Unity-based iOS binary.  
Focused on **anti-debug**, **jailbreak detection**, **integrity checks**, **hook detection**, and **stealth techniques**.

---

## Languages / Языки

- [English →](en/README.md)
- [Русский →](ru/README.md)

---

## Structure

```
cops-analysis/
├── en/                        # English analysis
│   ├── README.md
│   ├── 01_binary_overview.md
│   ├── 02_antidebug.md
│   ├── 03_jailbreak.md
│   ├── 04_integrity.md
│   ├── 05_hooks.md
│   ├── 06_stealth.md
│   └── 07_sideload.md
├── ru/                        # Russian analysis
│   ├── README.md
│   ├── 01_обзор_бинарника.md
│   ├── 02_антиотладка.md
│   ├── 03_детекция_джейла.md
│   ├── 04_целостность.md
│   ├── 05_хуки.md
│   ├── 06_стелс.md
│   └── 07_сайдлоад.md
├── pseudocode/                # Raw IDA decompiler output
│   ├── antidebug/
│   ├── jailbreak/
│   ├── integrity/
│   ├── hooks/
│   ├── stealth/
│   └── sideload/
├── strings/
│   ├── jailbreak_paths.txt    # All JB paths (plaintext + RC4-decrypted)
│   ├── encrypted_strings.txt  # Original encrypted data + key
│   └── all_security_strings.txt
└── scripts/
    └── rc4_decrypt.py         # Decryption script for encrypted strings
```

---

## Quick Summary

| Layer | SDK | Technique | Function |
|---|---|---|---|
| Anti-Debug | Unity | `sysctl` P_TRACED | `sub_311EC` |
| Anti-Debug | Google AdMob | Mach exception ports | `gadds_fmep` |
| Jailbreak | Google AdMob | RC4-encrypted path list (26 paths) | `gadjs_gjbs` / `gadjs_fua` |
| Jailbreak | Google AdMob | Debugserver path check | `sub_23D804` |
| Jailbreak | IronSource | Plain `fopen` path scan (21 paths) | `sub_B3B8` |
| Jailbreak | App (Swift) | Write-test + path check | `sub_B41700` |
| Integrity | App | FairPlay DRM (`LC_ENCRYPTION_INFO`) | `sub_18AC88` |
| Integrity | App (Swift) | App Attest (DeviceCheck) | `sub_46080`+ |
| Hooks | Mintegral | GOT scan via dyld callback | `_mtg_t_s` |
| Hooks | il2cpp | `objc_setHook_getClass` | `sub_1E98E44` |
| Stealth | il2cpp | `dlsym` + `fopen` iOS version read | `sub_1E989F4` |
| Sideload | Mintegral | `embedded.mobileprovision` presence | `+[MTGDeviceHandler hasEmbeddedMobileProvision]` |
| Sideload | IronSource | SC_Info + FairPlay + mobileprovision | `+[APMAEU isFAS]` |
| Sideload | IronSource | Full provisioning profile parser | `sub_16FA204` |
| Sideload | Google AdMob | `get-task-allow` byte scan in mobileprovision | `-[GADCrashReporter storeEnvironmentInfo]` |
