# 01 — Binary Overview

## Tech Stack

| Component | Details |
|---|---|
| Engine | Unity (il2cpp) |
| Language | Swift + Objective-C + C/C++ |
| Architecture | arm64 |
| Platform | iOS |

## Embedded SDKs

| SDK | Module | Purpose |
|---|---|---|
| Unity | built-in | Game engine, il2cpp runtime |
| Firebase Core | FirebaseCore.framework | Analytics, App Check integration |
| Firebase Crashlytics | FirebaseCrashlytics.framework | Crash reporting |
| Firebase Messaging | FirebaseMessaging.framework | Push notifications |
| Firebase Installations | FirebaseInstallations.framework | Device identity |
| Google Utilities | GoogleUtilities.framework | Firebase helpers |
| Unity PLCrashReporter | built-in | Unity crash reporter |
| IronSource SDK | IS-prefix classes | Ad mediation |
| Mintegral (MTG) | TheymesSdk.framework | Ad SDK (flagged in 2020) |
| Facebook SDK | FBSDK*.framework ×5 | Auth, sharing, gaming |
| Google AdMob | GAD/gad* functions | Advertising |
| Unity Ads | UADS-prefix | Ad SDK |
| Apple DeviceCheck | system | App Attest |
| nanopb | built-in | protobuf |

## Security-Relevant Imports

| Import | Address | Purpose |
|---|---|---|
| `_sysctl` | 0x51c2790 | Kernel info query (P_TRACED, boot time, CPU count) |
| `_sysctlbyname` | 0x51c2798 | Platform string query |
| `_getpid` | 0x51c20d0 | Own PID for sysctl query |
| `_dlopen` | 0x51c1f30 | Dynamic library loading |
| `_dlsym` | 0x51c1f38 | Runtime symbol resolution (stealth CF calls) |
| `_dladdr` | 0x51c1f18 | Address → library info (Mintegral GOT scan) |
| `_access` | 0x51c1cb8 | File existence check (JB paths) |
| `_stat` | 0x51c26a8 | File stat (JB paths) |
| `_lstat` | 0x51c2228 | Symlink stat (JB paths) |
| `_fopen` | 0x51c1fe8 | Direct file read (SystemVersion.plist, JB paths) |
| `_open` | 0x51c2348 | Low-level file open |
| `_opendir` | 0x51c2350 | Directory listing |
| `__dyld_image_count` | 0x51c1c68 | Count loaded images |
| `__dyld_get_image_header` | 0x51c1c50 | Get Mach-O header |
| `__dyld_get_image_name` | 0x51c1c58 | Get dylib path |
| `__dyld_get_image_vmaddr_slide` | 0x51c1c60 | ASLR slide |
| `__dyld_register_func_for_add_image` | 0x51c1c70 | Callback on new dylib load |
| `__dyld_register_func_for_remove_image` | 0x51c1c78 | Callback on dylib unload |
| `_task_get_exception_ports` | 0x51c27b8 | Mach exception port query |
| `_pthread_atfork` | 0x51c23b8 | Fork handler (Boehm GC) |
| `_objc_setHook_getClass` | 0x51c3088 | ObjC class lookup hook |
| `_mach_task_self_` | 0x51c2288 | Current task port |
| `_task_info` | 0x51c27c0 | Task information |
| `_thread_get_state` | 0x51c27f8 | Thread state (crash reporter) |
| `_exception_raise` | 0x51c1f50 | Mach exception raise |
| `_OBJC_CLASS_$_DCAppAttestService` | 0x51c2b08 | App Attest |

## Global State Flags

| Address | Name | Meaning |
|---|---|---|
| `0x4A4B528` | `dword_4A4B528` | AdMob JB status: -1=unknown, 0=clean, 1=jailbroken |
| `0x4DCC080` | `byte_4DCC080` | FairPlay DRM: 1=encrypted, 0=not encrypted |
| `0x4F3B990` | `dword_4F3B990` | iOS major version (from SystemVersion.plist) |
| `0x4F3B994` | `dword_4F3B994` | iOS minor version |
| `0x4F3B998` | `dword_4F3B998` | iOS patch version |
| `0x4DC6A00` | `dword_4DC6A00` | iOS major version (from UIDevice) |
| `0x4DC6A04` | `dword_4DC6A04` | iOS minor version (from UIDevice) |
| `0x4F3BBB8` | `byte_4F3BBB8` | iOS >= 14.0 flag |
| `0x4F3BBB9` | `byte_4F3BBB9` | iOS >= 15.0 flag |
| `0x4F3BBBA` | `byte_4F3BBBA` | iOS >= 16.0 flag |
| `0x4A46660` | `dword_4A46660` | App Attest: 0=OK, -1=unsupported, -2=error |
| `0x4A46670` | `xmmword_4A46670` | App Attest result Data (16 bytes) |
| `0x4F3BC6D` | `byte_4F3BC6D` | App Attest in-progress flag |
