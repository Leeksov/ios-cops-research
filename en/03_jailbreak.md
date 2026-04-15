# 03 — Jailbreak Detection

## Overview

Four independent jailbreak detection implementations exist in the binary, from three different SDKs plus the app itself.

---

## 1. Google AdMob — RC4-Encrypted Path List

**Functions:** `gadjs_gjbs` @ `0x23DF70` → `gadjs_fua` @ `0x244BCC`  
**SDK:** Google AdMob

### Encryption

The path list is stored **RC4-encrypted and hex-encoded** to prevent static analysis:

- **Key:** `"7a8f7h58"` (hardcoded at `0x3f1c3e4`)
- **Encrypted data:** `0x3f1c563` (hex string, pointer at `0x4a4b530`)
- **Algorithm:** `gasf(key, 8, hex_data, len, mode=0)` → unhex → RC4 decrypt

```python
# scripts/rc4_decrypt.py
def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)
```

### Decrypted Path List (26 paths)

```
/bin/bash
/usr/sbin/sshd
/Applications/Cydia.app
/Applications/blackra1n.app
/Applications/FakeCarrier.app
/Applications/Icy.app
/Applications/IntelliScreen.app
/Applications/MxTube.app
/Applications/RockApp.app
/Applications/SBSettings.app
/Applications/WinterBoard.app
/etc/apt
/Library/MobileSubstrate/MobileSubstrate.dylib
/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist
/Library/MobileSubstrate/DynamicLibraries/Veency.plist
/private/var/lib/cydia
/private/var/lib/apt/
/private/var/mobile/Library/SBSettings/Themes
/private/var/stash
/private/var/tmp/cr
/private/var/tmp/crw
/private/var/tmp/cydia.log
/private/var/tmp/st_data
/System/Library/LaunchDaemons/com.ikey.bbot.plist
/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist
/var/root/test.app
```

### Logic

```c
// gadjs_gjbs — cached check
int gadjs_gjbs(void) {
    if (dword_4A4B528 == -1) {   // not yet initialized
        const char *paths = rc4_decrypt(encrypted_paths, "7a8f7h58");
        int count = gadjs_fua(paths);  // access() each path
        dword_4A4B528 = (count > 0) ? 1 : 0;
        free(paths);
    }
    return dword_4A4B528;   // 0=clean, 1=jailbroken
}

// gadjs_fua — file access checker
int gadjs_fua(const char *paths) {
    int found = 0, total = 0;
    // split by ","
    for each token {
        total++;
        if (access(token, F_OK) != -1)   // file/dir exists
            found++;
    }
    return (total > 0) ? found : -1;
}
```

---

## 2. Google AdMob — Debugserver Path Check

**Function:** `sub_23D804` @ `0x23D804`  
**SDK:** Google AdMob

### Encrypted path

- **Key:** `"7a8f7h58"`
- **Encrypted data:** `0x3f1c44b` (pointer at `0x4a4b4e8`)
- **Decrypted:** `/Developer/usr/bin/debugserver`

This path exists when **Xcode Developer Tools** are installed on device (common during debugging sessions with jailbroken devices).

### Full decision tree

```c
int sub_23D804(void) {
    bool is_emulator = (gadds_cdev() & 1);   // emulator detection
    bool has_debugger = (gadds_fmep() != 0);  // exception port check

    if (is_emulator && has_debugger) return 6;
    if (is_emulator)                 return 4;
    if (has_debugger)                return 5;

    // Check: is /Developer/usr/bin/debugserver accessible?
    const char *path = rc4_decrypt(encrypted_string_1, "7a8f7h58");
    int found = gadjs_fua(path);
    free(path);

    return (found > 0) ? 2 : 1;
}
```

---

## 3. IronSource — Plain fopen Scan

**Function:** `sub_B3B8` @ `0x0B3B8`  
**SDK:** IronSource  
**Method:** Unencrypted — fully visible in static analysis

```c
bool sub_B3B8(void) {
    static const char *paths[] = {
        "/Applications/Cydia.app",
        "/Applications/blackra1n.app",
        "/Applications/FakeCarrier.app",
        "/Applications/Icy.app",
        "/Applications/IntelliScreen.app",
        "/Applications/MxTube.app",
        "/Applications/RockApp.app",
        "/Applications/SBSettings.app",
        "/Applications/WinterBoard.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist",
        "/Library/MobileSubstrate/DynamicLibraries/Veency.plist",
        "/Library/TweakInject/TweakInject.dylib",
        "/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        "/private/var/tmp/cydia.log",
        "/bin/bash",
        "/bin/su",
        "/bin/bzip2",
        "/bin/cat",
        "/bin/chmod",
        "/bin/mv",
        "/bin/ls",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/usr/bin/ssh",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "r");
        if (f) { fclose(f); return true; }
    }
    return false;
}
```

---

## 4. App (Swift) — Write Test

**Function:** `sub_B41700` @ `0xB41700`  
**SDK:** App (Swift, Unity game code)  
**Called by:** `sub_B40EE0` — device info struct builder

### Logic

1. **Path existence checks** via `NSFileManager.fileExistsAtPath:`
   - `/Applications/Cydia.app`
   - `/bin/bash`
   - `/usr/sbin/sshd`
   - `/etc/apt`
   - inline Swift small strings (additional paths)

2. **Write test** — attempts to write to a path that should be read-only on stock iOS  
   (`StringProtocol.write(toFile:atomically:encoding:)`)  
   If write succeeds → JB (filesystem is not properly sandboxed)

```c
bool sub_B41700(void) {
    NSFileManager *fm = [NSFileManager defaultManager];

    if ([fm fileExistsAtPath:@"/Applications/Cydia.app"]) return true;
    if ([fm fileExistsAtPath:@"/bin/bash"])                return true;
    if ([fm fileExistsAtPath:@"/usr/sbin/sshd"])           return true;
    if ([fm fileExistsAtPath:@"/etc/apt"])                 return true;
    // ... more inline Swift strings ...

    // Write-test to protected path
    NSError *error = nil;
    BOOL wrote = [/* test string */ writeToFile:/* protected path */
                                    atomically:YES
                                      encoding:NSUTF8StringEncoding
                                         error:&error];
    if (wrote) {
        [[NSFileManager defaultManager] removeItemAtPath:/* path */ error:nil];
        return true;  // JAILBROKEN
    }
    return false;  // CLEAN
}
```

---

## Summary Table

| # | SDK | Method | Paths | Encrypted? |
|---|---|---|---|---|
| 1 | Google AdMob | `access()` | 26 | RC4 (key: `7a8f7h58`) |
| 2 | Google AdMob | `access()` | 1 (`/Developer/usr/bin/debugserver`) | RC4 |
| 3 | IronSource | `fopen()` | 26 | No |
| 4 | App (Swift) | `fileExistsAtPath` + write test | 4+ | No |
