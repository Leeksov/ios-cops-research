// +[APMAEU isFAS] @ 0x18ab20
// SDK: IronSource (APM Analytics Environment Utils)
// "isFAS" = "is From App Store"
// Purpose: Detect whether the app is running from an App Store / TestFlight build
//          vs. a sideloaded / dev / ad-hoc / enterprise build

// Three App Store signals combined:
//  1. SC_Info directory (App Store DRM folder, absent in sideloads)
//  2. byte_4DCC080 — FairPlay cryptid (1 = encrypted, 0 = not)
//  3. embedded.mobileprovision absent (App Store builds have none)

bool isFAS(void)
{
    // Short-circuit: if isNOD() or isASRS() → already determined environment
    if ([APMAEU isNOD] || [APMAEU isASRS])
        return false;

    // ── Signal 1: SC_Info directory ──────────────────────────────────────
    // App Store builds contain <Bundle.app>/SC_Info/  (DRM metadata folder)
    // Sideloaded and dev builds do NOT have this directory
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *scInfoPath = [bundlePath stringByAppendingPathComponent:@"SC_Info"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:scInfoPath])
        return true;  // SC_Info present → App Store / TestFlight

    // ── Signal 2+3: FairPlay + no mobileprovision ────────────────────────
    // byte_4DCC080 set by sub_18AC88 (FairPlay DRM check)
    if (byte_4DCC080 /* cryptid != 0 */) {
        // FairPlay-encrypted binary. Now also check mobileprovision:
        // If it's encrypted AND has no .mobileprovision → App Store
        // If it's encrypted AND HAS a .mobileprovision → TestFlight
        // (TestFlight builds are FairPlay-encrypted but include a provisioning profile)
        NSString *mpPath = [[NSBundle mainBundle]
                            pathForResource:@"embedded" ofType:@"mobileprovision"];
        bool noMobileProvision = (mpPath.length == 0);
        return noMobileProvision;  // true = App Store, false = TestFlight
    }

    return false;  // Not encrypted, no SC_Info → sideload / dev
}

// Decision matrix:
// ┌──────────────────┬──────────┬──────────────────────┬────────────────┐
// │ Build type       │ SC_Info? │ cryptid (FairPlay)?  │ mobileprovision│
// ├──────────────────┼──────────┼──────────────────────┼────────────────┤
// │ App Store        │   YES    │        1             │    absent      │
// │ TestFlight       │   YES    │        1             │    present     │
// │ Ad-hoc           │   NO     │        0             │    present     │
// │ Enterprise       │   NO     │        0             │    present     │
// │ Dev/Xcode        │   NO     │        0             │    present     │
// │ Sideload (TrollStore etc) │ NO │   0              │  absent/present│
// └──────────────────┴──────────┴──────────────────────┴────────────────┘
