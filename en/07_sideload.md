# 07 — Sideload / Build-Type Detection

## Overview

Three independent sideload detection implementations exist across three SDKs. They identify whether the binary is running as an App Store build, TestFlight build, ad-hoc distribution, enterprise, or development/sideloaded install.

---

## Key Concepts

### `embedded.mobileprovision`

A provisioning profile file embedded in the `.app` bundle at signing time. It describes who signed the app and which devices are allowed to run it.

| Scenario | File present? |
|---|---|
| App Store | **No** (Apple strips it) |
| TestFlight | Yes |
| Ad-hoc | Yes |
| Enterprise | Yes |
| Dev / Xcode | Yes |
| Sideload (TrollStore, etc.) | Depends on signing tool |

### `SC_Info/` directory

A subdirectory created by the App Store and TestFlight inside the `.app` bundle. Contains DRM metadata. **Absent** in all non-Apple-distributed builds.

### `get-task-allow` entitlement

Inside `embedded.mobileprovision` → `Entitlements` dictionary:
- `true` → debug/developer signing. The OS allows a debugger to attach.
- `false` → release signing (ad-hoc / enterprise)
- Absent from App Store builds entirely (no mobileprovision)

---

## 1. Mintegral — Simple Presence Check

**Function:** `+[MTGDeviceHandler hasEmbeddedMobileProvision]` @ `0x7A9E70`  
**SDK:** Mintegral

```c
bool MTGDeviceHandler_hasEmbeddedMobileProvision(void)
{
    NSString *path = [[NSBundle mainBundle]
                      pathForResource:@"embedded" ofType:@"mobileprovision"];
    return (path != nil);
    // true  = dev / ad-hoc / enterprise / TestFlight
    // false = App Store
}
```

---

## 2. IronSource — Multi-Signal "isFAS" Check

**Function:** `+[APMAEU isFAS]` @ `0x18AB20`  
**SDK:** IronSource (APM — Ad Performance Measurement)  
**"isFAS"** = "is From App Store"

Combines three independent signals:

```c
bool isFAS(void)
{
    if ([APMAEU isNOD] || [APMAEU isASRS]) return false;

    // Signal 1: SC_Info directory (App Store / TestFlight DRM folder)
    NSString *scInfo = [[[NSBundle mainBundle] bundlePath]
                        stringByAppendingPathComponent:@"SC_Info"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:scInfo])
        return true;

    // Signal 2+3: FairPlay encrypted AND no mobileprovision = App Store
    if (byte_4DCC080 /* FairPlay cryptid != 0 */) {
        NSString *mp = [[NSBundle mainBundle]
                        pathForResource:@"embedded" ofType:@"mobileprovision"];
        return (mp.length == 0);  // absent = App Store; present = TestFlight
    }

    return false;
}
```

### Signal matrix

| Build type | SC_Info | FairPlay | mobileprovision | `isFAS` result |
|---|---|---|---|---|
| App Store | YES | 1 | absent | `true` |
| TestFlight | YES | 1 | present | `true` (SC_Info path) |
| Ad-hoc | NO | 0 | present | `false` |
| Enterprise | NO | 0 | present | `false` |
| Dev / Xcode | NO | 0 | present | `false` |
| Sideload | NO | 0 | absent/present | `false` |

---

## 3. IronSource — Full Provisioning Profile Parser

**Functions:**  
`sub_16FA0D8` @ `0x16FA0D8` (cached wrapper, `dispatch_once`)  
`sub_16FA204` @ `0x16FA204` (classifier)  
`sub_16B6CB0` @ `0x16B6CB0` (plist deserializer)  
`sub_16B6B68` @ `0x16B6B68` (XML extractor from DER blob)  
`sub_16B6AE8` @ `0x16B6AE8` (file reader)  
`sub_16B6A68` @ `0x16B6A68` (path resolver)  
**SDK:** IronSource (APMAEU module)

### Full call chain

```
sub_16FA0D8 (dispatch_once wrapper)
  └── sub_16FA204 (classifier)
        └── sub_16B6CB0 (plist deserializer)
              └── sub_16B6B68 (strip DER wrapper, extract XML)
                    └── sub_16B6AE8 (read file to NSString)
                          └── sub_16B6A68 (get path from NSBundle)
```

### Why the DER stripping is needed

`.mobileprovision` is a **CMS/DER-signed envelope** — binary data wrapping a plist. The plist XML is embedded in plaintext inside the blob. The code uses `NSScanner` to extract it:

```c
// sub_16B6B68 — strip DER wrapper
NSScanner *scanner = [NSScanner scannerWithString:rawFileContent];
[scanner scanUpToString:@"<plist" intoString:nil];  // skip binary header
NSString *xmlPart = nil;
[scanner scanUpToString:@"</plist>" intoString:&xmlPart];
return [NSString stringWithFormat:@"%@</plist>", xmlPart];
```

### Build type classifier

```c
// sub_16FA204 — result stored at *(ctx + 160)
void classify_build_type(context_t *ctx)
{
    ctx->build_type = 1;  // default: App Store

    NSDictionary *profile = mobileprovision_dict();
    if (!profile) return;  // no file → App Store

    if ([profile[@"ProvisionsAllDevices"] boolValue]) {
        ctx->build_type = 4;  // Enterprise
        return;
    }

    NSArray *devices = profile[@"ProvisionedDevices"];
    if (devices.count > 0) {
        NSDictionary *ents = profile[@"Entitlements"];
        bool getTaskAllow  = [ents[@"get-task-allow"] boolValue];
        ctx->build_type = getTaskAllow ? 2 : 3;
    }
}
```

### Result codes

| Code | Build type | Characteristics |
|---|---|---|
| `1` | App Store | No mobileprovision |
| `2` | Development / Debug | `ProvisionedDevices` + `get-task-allow = true` |
| `3` | Ad-hoc | `ProvisionedDevices` + `get-task-allow = false` |
| `4` | Enterprise | `ProvisionsAllDevices = true` |

---

## 4. Google AdMob — `get-task-allow` Byte Scan

**Function:** `-[GADCrashReporter storeEnvironmentInfo]` @ `0x30B148`  
**SDK:** Google AdMob

Does **not** fully parse the plist. Instead, raw-searches the `.mobileprovision` binary blob for the `get-task-allow` string, then scans for the adjacent XML boolean tag:

```c
// Simplified key portion of storeEnvironmentInfo
NSData *mpData = [NSData dataWithContentsOfURL:mpURL options:2 error:&err];

// Raw byte search — works on the DER envelope without parsing
NSData *key   = [@"get-task-allow" dataUsingEncoding:NSUTF8StringEncoding];
NSRange found = [mpData rangeOfData:key options:0 range:NSMakeRange(0, mpData.length)];

if (found.location == NSNotFound) {
    envDict[@"dev-build"] = @"0";  // key not present = not debug
    return;
}

// Scan forward from key position, find 3 occurrences of "<"
// Extract text between 2nd and 3rd "<" → XML tag: "true" or "false"
NSString *valueTag = /* bytes between bracket[1] and bracket[2] */;
bool isDevBuild = ([valueTag rangeOfString:@"true"].location != NSNotFound);

envDict[@"dev-build"] = isDevBuild ? @"1" : @"0";
// Sent to AdMob crash reporting via GADIssueHandlerSetEnvironmentInfo()
```

**Key `"dev-build"` in crash reports:**
- `"0"` → release / App Store signing
- `"1"` → debug/developer signing → sideload indicator sent to AdMob servers

---

## Summary

| # | SDK | Function | Method | Output |
|---|---|---|---|---|
| 1 | Mintegral | `+[MTGDeviceHandler hasEmbeddedMobileProvision]` | `pathForResource:ofType:` | bool |
| 2 | IronSource | `+[APMAEU isFAS]` | SC_Info + FairPlay + mobileprovision | bool |
| 3 | IronSource | `sub_16FA204` via `sub_16FA0D8` | Full plist parse | code 1–4 |
| 4 | Google AdMob | `-[GADCrashReporter storeEnvironmentInfo]` | Raw byte scan for `get-task-allow` | `"dev-build"`: `"0"`/`"1"` |

### Bypass

All four checks rely on the presence/absence of `embedded.mobileprovision` and `SC_Info/`.  
On a sideloaded build that injects a fake `embedded.mobileprovision` containing `ProvisionsAllDevices = true` and `get-task-allow = false`, checks 1, 3, 4 would misclassify as Enterprise. Check 2 (`isFAS`) would still return `false` unless `SC_Info/` is also planted.
