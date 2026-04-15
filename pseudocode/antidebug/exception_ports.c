// gadds_fmep @ 0x23D680
// Name decoded: GAD Debugger Survey — Find Mach Exception Ports
// SDK: Google AdMob
// Caller: sub_23D804 @ 0x23D804

unsigned int gadds_fmep(void)
{
    // Buffers for task_get_exception_ports output
    exception_mask_t    masks[10]    = {0};
    mach_msg_type_number_t count[2]  = {10, 1022};  // max=10, mask=0x3FE
    exception_handler_t handlers[10] = {0};
    exception_behavior_t behaviors[10] = {0};
    thread_state_flavor_t flavors[10] = {0};

    unsigned int debugger_count = 0;

    // Query all exception ports for the current task
    // mask 0x3FE = EXC_BAD_ACCESS | EXC_BAD_INSTRUCTION | EXC_ARITHMETIC |
    //              EXC_EMULATION | EXC_SOFTWARE | EXC_BREAKPOINT |
    //              EXC_SYSCALL | EXC_MACH_SYSCALL
    if (task_get_exception_ports(
            mach_task_self(),   // 0xFFFFFFFF
            0x3FE,              // all exception masks
            masks,
            &count[0],          // returns actual count
            handlers,
            behaviors,
            flavors) == KERN_SUCCESS)
    {
        for (mach_msg_type_number_t i = 0; i < count[0]; i++) {
            // A valid port that is not MACH_PORT_DEAD means a debugger
            // (lldb/debugserver always installs its own exception port)
            if (handlers[i] != MACH_PORT_NULL &&
                handlers[i] != MACH_PORT_DEAD)
            {
                debugger_count++;
            }
        }
    }

    return debugger_count;  // > 0 means debugger is attached
}


// sub_23D804 @ 0x23D804  — main AdMob device security check
// Called via: gadds_cds_0 @ 0x23D900
//
// Return codes:
//   1 = CLEAN
//   2 = JAILBROKEN
//   4 = EMULATOR
//   5 = DEBUGGER
//   6 = EMULATOR + DEBUGGER

int sub_23D804(void)
{
    bool is_emulator = (gadds_cdev() & 1) != 0;   // emulator check (impl unknown/obfuscated)
    bool has_debugger = (gadds_fmep() != 0);        // exception ports check

    if (is_emulator && has_debugger) return 6;
    if (is_emulator)                 return 4;
    if (has_debugger)                return 5;

    // JB file check — paths are RC4-encrypted in the binary
    // key="7a8f7h58", encrypted at 0x3f1c44b
    // Decrypted: "/Developer/usr/bin/debugserver"
    size_t len = strlen(ptr_a655581cbba3c53[0]);
    const char *paths = gasf("7a8f7h58", 8, ptr_a655581cbba3c53[0], len, 0);

    int found = gadjs_fua(paths);  // access() each path
    ggs_gad_fds(paths);            // free decrypted buffer

    return (found > 0) ? 2 : 1;
}
