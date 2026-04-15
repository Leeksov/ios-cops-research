// sub_B41700 @ 0xB41700
// SDK: App (Swift, Unity game code)
// Method: NSFileManager.fileExistsAtPath + write test
// Called by: sub_B40EE0 (device info struct builder)

bool sub_B41700(void)
{
    NSFileManager *fm = [NSFileManager defaultManager];

    // --- Path checks via fileExistsAtPath ---
    // off_4A68A28 → ptr to "/Applications/Cydia.app"
    if ([fm fileExistsAtPath:@"/Applications/Cydia.app"])
        goto JAILBROKEN;

    // 0x4a68a30 → "/bin/bash"
    if ([fm fileExistsAtPath:@"/bin/bash"])
        goto JAILBROKEN;

    // Swift small string 0xEE00646873732F6E → "/n/ssh" (likely "/usr/bin/ssh", 7 chars)
    if ([fm fileExistsAtPath:/* Swift inline string */])
        goto JAILBROKEN;

    // Swift small string 0xEE00646873732F6E decoded → "/usr/sbin/sshd"
    if ([fm fileExistsAtPath:@"/usr/sbin/sshd"])
        goto JAILBROKEN;

    // 0x4a68a40 → "/usr/sbin/sshd" (from global)
    // 0x4a68a50 → "/etc/apt"
    if ([fm fileExistsAtPath:@"/etc/apt"])
        goto JAILBROKEN;

    // --- Write test ---
    // Try to write a test file to a path that should be read-only on stock iOS
    // Path composed from Swift string internals (0xD000000000000016 + 0x80000000040131D0)
    // Likely something like "/private/jb_test" or "/var/mobile/jb_test"
    NSString *testPath = /* Swift bridged string at v31/v32 */;
    NSError *error = nil;

    BOOL wrote = [/* some string */ writeToFile:testPath
                                     atomically:YES
                                       encoding:NSUTF8StringEncoding
                                          error:&error];
    if (wrote) {
        // Successfully wrote to protected path → JB
        [fm removeItemAtPath:testPath error:nil];
        goto JAILBROKEN;
    }

    return false;  // CLEAN

JAILBROKEN:
    return true;
}
