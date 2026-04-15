// sub_311EC @ 0x311EC
// Source file hint: UnityAppController.mm:805
// Function name hint: isDebuggerAttachedToConsole
// SDK: Unity AppController

void sub_311EC(void)
{
    // --- iOS version detection (stored in globals) ---
    UIDevice *dev = [[UIDevice currentDevice] retain];
    NSString *sysVer = [[dev systemVersion] retain];
    [dev release];

    char *end = NULL;
    int major = (int)strtoul([sysVer UTF8String], &end, 10);
    int minor = (end && *end == '.') ? (int)strtoul(end + 1, NULL, 10) : 0;

    dword_4DC6A00 = major;    // iOS major version
    dword_4DC6A04 = minor;    // iOS minor version

    // Version flags (>= 14.0, >= 15.0, >= 16.0)
    byte_4F3BBB8 = ([sysVer compare:@"14.0" options:NSNumericSearch] != NSOrderedAscending);
    byte_4F3BBB9 = ([sysVer compare:@"15.0" options:NSNumericSearch] != NSOrderedAscending);
    byte_4F3BBBA = ([sysVer compare:@"16.0" options:NSNumericSearch] != NSOrderedAscending);

    // --- Polyfill missing UIScreen/UIView methods on old iOS ---
    if (![UIScreen instancesRespondToSelector:@selector(maximumFramesPerSecond)]) {
        IMP impl = imp_implementationWithBlock(/* block returning 60 */);
        class_replaceMethod([UIScreen class], @selector(maximumFramesPerSecond), impl, "q16@0:8");
    }
    if (![UIView instancesRespondToSelector:@selector(safeAreaInsets)]) {
        IMP impl = imp_implementationWithBlock(/* block returning UIEdgeInsetsZero */);
        class_replaceMethod([UIView class], @selector(safeAreaInsets), impl, "{UIEdgeInsets=dddd}16@0:8");
    }

    // --- Anti-debug: sysctl P_TRACED check ---
    // CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1, getpid()
    int mib[4];
    mib[0] = 1;   // CTL_KERN
    mib[1] = 14;  // KERN_PROC
    mib[2] = 1;   // KERN_PROC_PID
    mib[3] = getpid();

    struct kinfo_proc kinfo;
    size_t size = sizeof(kinfo);

    if (sysctl(mib, 4, &kinfo, &size, NULL, 0) != 0) {
        __assert_rtn("isDebuggerAttachedToConsole",
                     "UnityAppController.mm", 805, "junk == 0");
    }

    // P_TRACED = 0x800 in kp_proc.p_flag
    // isatty(1) checks if stdout is a terminal (Xcode console)
    if ((kinfo.kp_proc.p_flag & 0x800) == 0 || !isatty(1)) {
        sub_16FE7E4(sub_310E4);  // redirect logging, does NOT abort
    }

    [sysVer release];
}
