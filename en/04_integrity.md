# 04 — Integrity Checks

## Overview

Two independent integrity mechanisms verify that the binary is a legitimate, unmodified App Store build.

---

## 1. FairPlay DRM Check

**Function:** `sub_18AC88` @ `0x18AC88`  
**Called by:** IronSource APM @ `0x18A030`  
**Output:** `byte_4DCC080` @ `0x4DCC080`

### What it checks

Reads the Mach-O load commands of the main executable and looks for `LC_ENCRYPTION_INFO` (32-bit) or `LC_ENCRYPTION_INFO_64` (64-bit). If found, reads the `cryptid` field:

| `cryptid` | Meaning |
|---|---|
| `1` | FairPlay-encrypted → App Store / TestFlight build |
| `0` | Not encrypted → sideloaded / cracked / dev build |

### Pseudocode

```c
void sub_18AC88(id caller)
{
    uint32_t image_count = _dyld_image_count();
    if (image_count == 0) { byte_4DCC080 = 0; return; }

    for (uint32_t i = 0; i < image_count; i++) {
        const struct mach_header *hdr = _dyld_get_image_header(i);
        if (!hdr || hdr->filetype != MH_EXECUTE /* 2 */)
            continue;

        // Walk load commands
        uint32_t offset = (hdr->magic == MH_MAGIC_64) ? 32 : 28;
        struct load_command *lc = (struct load_command *)((char *)hdr + offset);

        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            uint32_t cmd = lc->cmd;
            bool is_enc_info = (hdr->magic == MH_MAGIC_64 && cmd == 44 /*LC_ENCRYPTION_INFO_64*/)
                            || (cmd == 33 /*LC_ENCRYPTION_INFO*/);

            if (is_enc_info) {
                // struct encryption_info_command:
                //   [0] cmd, [1] cmdsize, [2] cryptoff, [3] cryptsize, [4] cryptid
                uint32_t cryptid = ((uint32_t *)lc)[4];
                byte_4DCC080 = (cryptid != 0) ? 1 : 0;
                return;
            }
            lc = (struct load_command *)((char *)lc + lc->cmdsize);
        }
        break;
    }
    byte_4DCC080 = 0;
}
```

### Result interpretation

```
byte_4DCC080 == 1  →  FairPlay encrypted  →  legitimate App Store build
byte_4DCC080 == 0  →  Not encrypted       →  sideload / cracked / dev build
```

### Bypass

Patch `cryptid` field in memory before `sub_18AC88` runs, or hook `_dyld_get_image_header` to return a fake Mach-O header with `cryptid = 1`.

---

## 2. Apple DeviceCheck App Attest

**Entry:** `sub_46080` @ `0x46080`  
**SDK:** Apple DeviceCheck (`DCAppAttestService`)  
**Framework:** `DeviceCheck.framework` → `_OBJC_CLASS_$_DCAppAttestService`

### Purpose

App Attest cryptographically links a specific device + app build to Apple's servers. The binary generates a signed attestation that can be sent to the game server to prove:
1. Running on a real Apple device (not an emulator)
2. Binary has not been tampered with

### Full call flow

```
sub_46080  (entry)
  ├─ [DCAppAttestService sharedService].isSupported
  │    FALSE → dword_4A46660 = -1, return
  │    TRUE  → sub_4557C → sub_45594
  │
sub_45594  (key load / generate)
  ├─ fileExistsAtPath: <AppSupport>/attestKeyId
  │    YES → load keyId from disk → sub_46200
  │    NO  → [svc generateKeyWithCompletionHandler:] (async)
  │           → sub_45A50: write keyId to disk
  │           → sub_46200
  │
sub_46200  (attest key)
  ├─ compute SHA256(clientData) via sub_48150/sub_47B00
  ├─ [svc attestKey:clientDataHash:completionHandler:] (async)
  │    error  → sub_466D0: dword_4A46660 = error.rawValue or -2
  │    success → sub_464C0: xmmword_4A46670 = data, dword_4A46660 = 0
  │
sub_471A0  (export assertion — synchronous)
  └─ dispatch_semaphore + swift_task_create → sub_46DD8
       → base64-encode result → return char* (caller must free)
```

### Pseudocode (entry + key generation)

```c
// sub_46080 — entry, checks device support
void sub_46080(void)
{
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    BOOL supported = [svc isSupported];
    [svc release];

    if (!supported) {
        dword_4A46660 = -1;   // not supported
        byte_4F3BC6D  = 0;    // clear in-progress flag
        return;
    }
    sub_4557C(priority);      // → sub_45594
}

// sub_45594 — load or generate attestation key
void sub_45594(void)
{
    NSURL *keyURL = [<AppSupport> URLByAppendingPathComponent:@"attestKeyId"];

    if ([[NSFileManager defaultManager] fileExistsAtPath:keyURL.path]) {
        // Load cached key
        NSString *keyId = [NSString stringWithContentsOfURL:keyURL
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
        goto attest;  // sub_46200
    }

    // Generate new key (async)
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    [svc generateKeyWithCompletionHandler:^(NSString *keyId, NSError *error) {
        if (error) { swift_continuation_throwingResumeWithError(error); return; }
        swift_continuation_throwingResume(keyId);
    }];
    await_continuation();

    sub_45A50();  // write keyId to disk
}

// sub_46200 — attest the key against server
void sub_46200(void)
{
    SHA256Digest digest = SHA256.finalize(clientData);
    NSData *hash = [NSData dataWithBytes:digest.bytes length:32];

    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    [svc attestKey:keyId clientDataHash:hash completionHandler:^(NSData *att, NSError *err) {
        if (err) { swift_continuation_throwingResumeWithError(err); return; }
        swift_continuation_throwingResume(att);
    }];
    await_continuation();

    if (error) sub_466D0();   // error path
    else        sub_464C0();  // success path
}

// sub_464C0 — success
void sub_464C0(void)
{
    xmmword_4A46670 = attestationData;  // store 16-byte Swift Data handle
    dword_4A46660   = 0;                // status: SUCCESS
    byte_4F3BC6D    = 0;
}

// sub_466D0 — failure
void sub_466D0(void)
{
    dword_4A46660 = (error is UserKeyError) ? error.rawValue : -2;
    byte_4F3BC6D  = 0;
}
```

### Pseudocode (export assertion)

```c
// sub_471A0 — synchronous wrapper, returns base64 assertion as C string
char *sub_471A0(int priority)
{
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    if (![svc isSupported]) { [svc release]; return NULL; }
    [svc release];

    SwiftObject *result = swift_allocObject(...);
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    swift_task_create(priority, /*closure*/, result);
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

    if (result->data != NULL) {
        Data keyData = sub_46814(keyString);
        String b64  = keyData.base64EncodedString(options: 0);
        char *output = strdup(b64.utf8CString + 32);  // skip Swift header
        swift_release(result);
        return output;  // caller must free()
    }
    swift_release(result);
    return NULL;
}
```

### Global state flags

| Address | Name | Value | Meaning |
|---|---|---|---|
| `0x4A46660` | `dword_4A46660` | `0` | Attestation succeeded |
| `0x4A46660` | `dword_4A46660` | `-1` | Device doesn't support App Attest |
| `0x4A46660` | `dword_4A46660` | `-2` | Unknown error |
| `0x4A46660` | `dword_4A46660` | other | `UserKeyError.rawValue` |
| `0x4A46670` | `xmmword_4A46670` | — | Attestation result data (16 bytes) |
| `0x4F3BC6D` | `byte_4F3BC6D` | `1` | Attestation in progress |

### Bypass

App Attest is extremely difficult to bypass without a hardware-level exploit. Practical mitigations on a jailbroken device:
- `DCAppAttestService.isSupported` returns `NO` on most jailbroken devices → binary reports `-1` (unsupported) rather than a tampered result
- Server-side should treat `dword_4A46660 == -1` on non-simulator devices as suspicious

---

## Summary

| Check | Function | Output flag | Clean | Tampered |
|---|---|---|---|---|
| FairPlay DRM | `sub_18AC88` | `byte_4DCC080` | `1` | `0` |
| App Attest | `sub_46080`+ | `dword_4A46660` | `0` | `-1`/`-2`/other |
