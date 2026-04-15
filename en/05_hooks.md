# 05 — Hook / Injection Detection

## Overview

Two hook detection mechanisms exist — one from Mintegral SDK (GOT scanner) and one from Unity's il2cpp runtime (ObjC class lookup hook).

---

## 1. Mintegral — GOT Scanner

**Functions:** `_mtg_t_s` @ `0x806EF8` → `sub_806FC8` @ `0x806FC8`  
**SDK:** Mintegral (TheymesSdk)  
**Note:** This behavior was flagged as spyware in a 2020 Kochava/Snyk security report.

### What it does

Registers a `_dyld_register_func_for_add_image` callback that fires for **every loaded dylib** at startup and whenever a new library is loaded. For each image, it:

1. Parses Mach-O load commands to locate `__DATA` / `__DATA_CONST` segments
2. Scans sections of type `S_LAZY_SYMBOL_POINTERS` (6) and `S_NON_LAZY_SYMBOL_POINTERS` (7) — these are the GOT/PLT
3. Compares each pointer against a list of watched symbol addresses
4. If a match is found → hook detected

### Registration pseudocode

```c
// _mtg_t_s — register GOT watcher for a pattern list
int mtg_t_s(const void *patterns, size_t count)
{
    struct mtg_watcher *node = malloc(sizeof(struct mtg_watcher));
    node->patterns = malloc(24 * count);
    memcpy(node->patterns, patterns, 24 * count);
    node->count = count;

    // Insert into global linked list (qword_4DD67F0)
    node->next = qword_4DD67F0;
    qword_4DD67F0 = (uintptr_t)node;

    if (node->next) {
        // Watchers already exist — scan all currently loaded images now
        uint32_t n = _dyld_image_count();
        for (uint32_t i = 0; i < n; i++)
            sub_806FC8(_dyld_get_image_header(i),
                       _dyld_get_image_vmaddr_slide(i));
    } else {
        // First watcher — register for future loads
        _dyld_register_func_for_add_image(sub_806FC8);
    }
    return 0;
}
```

### Per-image scanner pseudocode

```c
// sub_806FC8 — called for every loaded dylib
void sub_806FC8(const mach_header *hdr, intptr_t slide)
{
    Dl_info info;
    if (!dladdr(hdr, &info)) return;

    // Parse load commands — find __LINKEDIT, __TEXT, LC_DYSYMTAB
    struct segment_command *link_seg  = NULL;
    struct dysymtab_command *dysymtab = NULL;
    // ... (walk hdr->ncmds) ...

    if (!dysymtab || !dysymtab->nindirectsyms) return;

    uintptr_t linkedit_base = link_seg->vmaddr + slide - link_seg->fileoff;

    // Walk __DATA and __DATA_CONST segments
    for each segment in [__DATA, __DATA_CONST] {
        for each section {
            uint8_t type = section->flags & 0xFF;
            if (type == 6 /*S_LAZY_SYMBOL_POINTERS*/ ||
                type == 7 /*S_NON_LAZY_SYMBOL_POINTERS*/)
            {
                // sub_8071A8: compare GOT entries against watched patterns
                sub_8071A8(qword_4DD67F0, section, slide,
                           linkedit_base + symtab_offset,
                           linkedit_base + strtab_offset,
                           linkedit_base + dysymtab->indirectsymoff);
            }
        }
    }
}
```

### Security implications

| Behavior | Impact |
|---|---|
| Scans all loaded images | Can read symbol tables of unrelated SDKs |
| Registers persistent callback | Fires for every future `dlopen` call |
| Uses `dladdr` on every image header | Can fingerprint all loaded libraries |
| GOT scanning across all dylibs | Beyond hook self-protection — potential spyware vector |

---

## 2. Unity il2cpp — ObjC Class Lookup Hook

**Function:** `sub_1E98E44` @ `0x1E98E44`  
**SDK:** Unity il2cpp runtime  
**Import used:** `_objc_setHook_getClass` @ `0x51c3088`

### What it does

Installs a custom hook into the Objective-C runtime's class lookup path using `objc_setHook_getClass`. This intercepts every `objc_getClass("ClassName")` call made from within il2cpp-managed code.

**Purpose:** Detect if an attacker has injected a fake class with the same name as a Unity/il2cpp class — a technique used by some game cheats to intercept il2cpp method calls.

### Import evidence

```
_objc_setHook_getClass  @ 0x51c3088
```

This function is available from iOS 13+ and is part of Apple's official ObjC runtime API for this exact use case.

### Decompiled stub

IDA decompiles `sub_1E98E44` as an empty stub `{ ; }` — the function body may be:
- Inlined by the compiler
- Located at a different address post-ASLR
- Stripped/obfuscated

The import of `_objc_setHook_getClass` in the binary confirms the feature is used at runtime even if the specific installation site is not visible in static analysis.

### How the hook works (runtime)

```c
// Conceptual — actual addresses differ at runtime
typedef BOOL (*objc_hook_getClass)(const char *name, Class *outClass);

BOOL custom_getClass_hook(const char *name, Class *outClass) {
    // Check if the class name matches an expected il2cpp class
    Class found = objc_lookUpClass(name);
    if (found) {
        // Verify the class is in the expected binary image (not injected)
        Dl_info info;
        dladdr((__bridge void *)found, &info);
        if (info.dli_fname != expected_binary_path) {
            // Class found in wrong binary → injection detected
            log_tamper_event();
        }
    }
    *outClass = found;
    return found != NULL;
}

objc_setHook_getClass(custom_getClass_hook, &previous_hook);
```

---

## Summary

| # | SDK | Technique | Trigger | Detection target |
|---|---|---|---|---|
| 1 | Mintegral | GOT scan via `_dyld_register_func_for_add_image` | Every dylib load | Hooked function pointers |
| 2 | Unity il2cpp | `objc_setHook_getClass` | Every ObjC class lookup | Injected fake classes |
