# 02 — Anti-Debug

## 1. sysctl + P_TRACED (Unity)

**Function:** `sub_311EC` @ `0x311EC`  
**Source hint:** `UnityAppController.mm:805`, function `isDebuggerAttachedToConsole`  
**SDK:** Unity

### How it works

Queries the kernel for process information about itself and checks the `P_TRACED` flag:

```c
int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
struct kinfo_proc kinfo;
size_t size = sizeof(kinfo);

if (sysctl(mib, 4, &kinfo, &size, NULL, 0) != 0)
    __assert_rtn("isDebuggerAttachedToConsole",
                 "UnityAppController.mm", 805, "junk == 0");

// P_TRACED = 0x800
if ((kinfo.kp_proc.p_flag & 0x800) == 0 || !isatty(1)) {
    sub_16FE7E4(sub_310E4);   // redirect output — does NOT abort
}
```

### Behavior
- **Does NOT kill the process** — just redirects logging
- Additional `isatty(1)` check: if debugger is present but no terminal → redirect
- Runs during Unity initialization (AppController setup)

### Bypass
- Hook `sysctl` → clear `P_TRACED` bit in returned `kinfo_proc`
- Hook `isatty` → return 1

---

## 2. Mach Exception Ports (Google AdMob)

**Function:** `gadds_fmep` @ `0x23D680`  
**Name decoded:** GAD Debugger Survey — Find Mach Exception Ports  
**SDK:** Google AdMob  
**Caller:** `sub_23D804` @ `0x23D804`

### How it works

When a debugger (lldb/debugserver) attaches to a process, it installs its own Mach exception port handler. This function detects that:

```c
exception_mask_t    masks[10]    = {0};
mach_msg_type_number_t count[2]  = {10, 1022};
exception_handler_t handlers[10] = {0};
exception_behavior_t behaviors[10] = {0};
thread_state_flavor_t flavors[10] = {0};

// Query all exception ports: mask 0x3FE covers all exception types
task_get_exception_ports(mach_task_self(), 0x3FE,
    masks, &count[0], handlers, behaviors, flavors);

unsigned int debugger_count = 0;
for (mach_msg_type_number_t i = 0; i < count[0]; i++) {
    // Valid port ≠ null and ≠ MACH_PORT_DEAD → debugger port
    if (handlers[i] != MACH_PORT_NULL && handlers[i] != MACH_PORT_DEAD)
        debugger_count++;
}
return debugger_count;  // > 0 = debugger detected
```

### Result codes from `sub_23D804`

| Code | Meaning |
|---|---|
| 1 | CLEAN |
| 2 | JAILBROKEN |
| 4 | EMULATOR |
| 5 | DEBUGGER |
| 6 | EMULATOR + DEBUGGER |

### Bypass
- Hook `task_get_exception_ports` → return empty handler list
- Remove debugserver exception port before calling (complex)

---

## 3. Boot Time Measurement (Google AdMob)

**Function:** `gadaus_tsbis` @ `0x23D21C`  
**Name decoded:** GAD Analytics Uptime — Time Since Boot Is Suspicious  
**SDK:** Google AdMob

### How it works

```c
// CTL_KERN=1, KERN_BOOTTIME=21 → {tv_sec, tv_usec}
int mib[2] = { 0x15, 0x00000001 };
struct timeval boottime;
size_t size = 16;
sysctl(mib, 2, &boottime, &size, NULL, 0);

time_t now = time(NULL);
return now - boottime.tv_sec;   // uptime in seconds
```

### Usage
Used for timing-based analytics. A very short uptime on a "real" device can indicate:
- Device was recently rebooted (potentially for a jailbreak)
- Running in an emulator/simulator (resets frequently)

### Bypass
Hook `sysctl` → return a realistic boot time (24+ hours ago)
