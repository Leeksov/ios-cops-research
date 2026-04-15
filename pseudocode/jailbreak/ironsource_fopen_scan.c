// sub_B3B8 @ 0x0B3B8
// SDK: IronSource (called via sub_2353560 @ 0x2353560)
// Method: plain fopen() — no encryption, fully visible in static analysis

bool sub_B3B8(void)
{
    // Try to open each known JB path as read-only
    // Returns non-zero on first match

    static const char *jb_paths[] = {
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

    for (int i = 0; jb_paths[i] != NULL; i++) {
        FILE *f = fopen(jb_paths[i], "r");
        if (f) {
            fclose(f);
            return true;  // JB detected
        }
    }
    return false;
}

// Wrapper used by il2cpp bridge:
// sub_2353560 @ 0x2353560
bool sub_2353560(void) {
    return (unsigned int)sub_B3B8() != 0;
}
