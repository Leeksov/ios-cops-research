# 06 — Stealth Techniques

## Overview

The binary uses one primary stealth technique: reading the iOS version through an obfuscated code path that bypasses common hooking targets.

---

## 1. Stealth iOS Version Read via `dlsym` + `fopen`

**Function:** `sub_1E989F4` @ `0x1E989F4`  
**SDK:** Unity il2cpp  
**Called by:** iOS version gate logic  
**Output:** `dword_4F3B990` (major), `dword_4F3B994` (minor), `dword_4F3B998` (patch)

### Why this is stealthy

Normal iOS version detection calls `[UIDevice currentDevice].systemVersion` — a trivially hookable ObjC method. This function instead:

1. **Resolves all CoreFoundation functions at runtime via `dlsym`** — they do not appear in the binary's import table
2. **Reads `/System/Library/CoreServices/SystemVersion.plist` directly with `fopen`** — bypasses all ObjC/UIKit layers

Result: if a jailbreak tweak hooks `[UIDevice systemVersion]`, it won't affect this path. A discrepancy between the two reads is itself a jailbreak indicator.

### Pseudocode

```c
void sub_1E989F4(void)
{
    // Guard: run only once
    if (qword_4F3B9B0 && (result == 0)) return;
    if (!&__availability_version_check) return;
    qword_4F3B9B0 = (uintptr_t)&__availability_version_check;

    // ─── Resolve CF functions via dlsym — NOT in import table ───
    const void *kNull = *(const void **)dlsym(RTLD_DEFAULT, "kCFAllocatorNull");
    if (!kNull) return;

    typedef CFDataRef (*CFDataCreate_t)(CFAllocatorRef, const UInt8 *, CFIndex, CFAllocatorRef);
    CFDataCreate_t CFDataCreate = dlsym(RTLD_DEFAULT, "CFDataCreateWithBytesNoCopy");
    if (!CFDataCreate) return;

    // Try modern API first, fall back to legacy
    uintptr_t CFPlistNew = (uintptr_t)dlsym(RTLD_DEFAULT, "CFPropertyListCreateWithData");
    uintptr_t CFPlistOld = (uintptr_t)dlsym(RTLD_DEFAULT, "CFPropertyListCreateFromXMLData");
    if (!CFPlistNew && !CFPlistOld) return;

    typedef CFStringRef (*CFStrCreate_t)(CFAllocatorRef, const char *, CFStringEncoding, CFAllocatorRef);
    CFStrCreate_t CFStrCreate = dlsym(RTLD_DEFAULT, "CFStringCreateWithCStringNoCopy");
    if (!CFStrCreate) return;

    typedef const void *(*CFDictGet_t)(CFDictionaryRef, const void *);
    CFDictGet_t CFDictGet = dlsym(RTLD_DEFAULT, "CFDictionaryGetValue");
    if (!CFDictGet) return;

    typedef CFTypeID (*CFGetTypeID_t)(CFTypeRef);
    CFGetTypeID_t CFGetTypeID = dlsym(RTLD_DEFAULT, "CFGetTypeID");

    typedef CFTypeID (*CFStrTypeID_t)(void);
    CFStrTypeID_t CFStrTypeID = dlsym(RTLD_DEFAULT, "CFStringGetTypeID");

    typedef Boolean (*CFStrGetCStr_t)(CFStringRef, char *, CFIndex, CFStringEncoding);
    CFStrGetCStr_t CFStrGetCStr = dlsym(RTLD_DEFAULT, "CFStringGetCString");

    typedef void (*CFRelease_t)(CFTypeRef);
    CFRelease_t CFRelease_fn = dlsym(RTLD_DEFAULT, "CFRelease");
    if (!CFRelease_fn) return;

    // ─── Read plist directly — bypasses [UIDevice systemVersion] hooks ───
    FILE *f = fopen("/System/Library/CoreServices/SystemVersion.plist", "r");
    if (!f) return;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    rewind(f);

    void *buf = malloc((size_t)fsize);
    if (fread(buf, 1, (size_t)fsize, f) == (size_t)fsize) {

        CFDataRef data = CFDataCreate(NULL, buf, fsize, kNull);
        if (data) {
            // Parse plist
            CFPropertyListRef plist = CFPlistNew
                ? ((CFPropertyListRef(*)(CFAllocatorRef, CFDataRef, CFOptionFlags, ...))CFPlistNew)
                      (NULL, data, 0, NULL, NULL)
                : ((CFPropertyListRef(*)(CFAllocatorRef, CFDataRef, CFOptionFlags, ...))CFPlistOld)
                      (NULL, data, 0, NULL);

            if (plist) {
                CFStringRef key = CFStrCreate(NULL, "ProductVersion",
                                              kCFStringEncodingUTF8, kNull);
                if (key) {
                    CFStringRef version = (CFStringRef)CFDictGet(plist, key);
                    CFRelease_fn(key);

                    if (version && CFGetTypeID(version) == CFStrTypeID()) {
                        char vbuf[32] = {0};
                        if (CFStrGetCStr(version, vbuf, 32, kCFStringEncodingUTF8)) {
                            // Parse "major.minor.patch" → store in global vars
                            sscanf(vbuf, "%d.%d.%d",
                                   &dword_4F3B990,   // major
                                   &dword_4F3B994,   // minor
                                   &dword_4F3B998);  // patch
                        }
                    }
                }
                CFRelease_fn(plist);
            }
            CFRelease_fn(data);
        }
    }

    free(buf);
    fclose(f);
}
```

### Symbols resolved at runtime (not in import table)

| Symbol | Purpose |
|---|---|
| `kCFAllocatorNull` | No-op deallocator for CFData wrapper |
| `CFDataCreateWithBytesNoCopy` | Wrap raw bytes as CFData |
| `CFPropertyListCreateWithData` | Parse plist (modern, iOS 4+) |
| `CFPropertyListCreateFromXMLData` | Parse plist (legacy fallback) |
| `CFStringCreateWithCStringNoCopy` | Create CFString key |
| `CFDictionaryGetValue` | Look up `ProductVersion` key |
| `CFGetTypeID` | Type-check the value |
| `CFStringGetTypeID` | Compare against CFString type |
| `CFStringGetCString` | Extract C string |
| `CFRelease` | Release CF objects |

### Global output flags

| Address | Name | Content |
|---|---|---|
| `0x4F3B990` | `dword_4F3B990` | iOS major version (e.g. `17`) |
| `0x4F3B994` | `dword_4F3B994` | iOS minor version (e.g. `4`) |
| `0x4F3B998` | `dword_4F3B998` | iOS patch version (e.g. `1`) |
| `0x4F3BBB8` | `byte_4F3BBB8` | `1` if iOS >= 14.0 |
| `0x4F3BBB9` | `byte_4F3BBB9` | `1` if iOS >= 15.0 |
| `0x4F3BBBA` | `byte_4F3BBBA` | `1` if iOS >= 16.0 |

### Bypass

Hook `fopen` and intercept calls to `/System/Library/CoreServices/SystemVersion.plist`. Return a spoofed plist with the expected version string, matching whatever `[UIDevice systemVersion]` returns.

---

## Dual-Version Comparison (Anti-Hook)

The binary reads the iOS version via **two independent paths**:

| Path | Function | Global flags |
|---|---|---|
| `fopen` + `dlsym` (stealth) | `sub_1E989F4` | `dword_4F3B990/4/8` |
| `UIDevice.systemVersion` (standard) | via ObjC | `dword_4DC6A00/4` |

If these two version reads **disagree**, it strongly suggests that `[UIDevice systemVersion]` has been hooked by a jailbreak tweak — an additional jailbreak signal that does not require any path existence checks.
