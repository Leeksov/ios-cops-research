// sub_1E989F4 @ 0x1E989F4
// Purpose: Read iOS version stealthily, bypassing UIDevice hooks
// Technique: Resolve CF functions via dlsym at runtime + fopen SystemVersion.plist
// Result: stored in dword_4F3B990 (major), 4F3B994 (minor), 4F3B998 (patch)

void sub_1E989F4(void)
{
    // Guard: only run once
    if (qword_4F3B9B0 && (result == 0)) return;

    if (!&__availability_version_check) return;
    qword_4F3B9B0 = (uintptr_t)&__availability_version_check;

    // ── Resolve all CF functions via dlsym (RTLD_DEFAULT = 0xFFFFFFFFFFFFFFFE) ──
    // This avoids static imports — the functions don't appear in the import table!
    // If UIDevice.systemVersion is hooked, this still gets the real version.

    const void *kNull = *(const void **)dlsym(RTLD_DEFAULT, "kCFAllocatorNull");
    if (!kNull) return;

    // CFDataCreateWithBytesNoCopy(alloc, bytes, len, bytesDeallocator)
    typedef CFDataRef (*CFDataCreate_t)(CFAllocatorRef, const UInt8 *, CFIndex, CFAllocatorRef);
    CFDataCreate_t CFDataCreate = dlsym(RTLD_DEFAULT, "CFDataCreateWithBytesNoCopy");
    if (!CFDataCreate) return;

    // CFPropertyListCreateWithData  (iOS 4+)
    // OR CFPropertyListCreateFromXMLData (legacy fallback)
    uintptr_t CFPlistNew = (uintptr_t)dlsym(RTLD_DEFAULT, "CFPropertyListCreateWithData");
    uintptr_t CFPlistOld = (uintptr_t)dlsym(RTLD_DEFAULT, "CFPropertyListCreateFromXMLData");
    if (!CFPlistNew && !CFPlistOld) return;

    typedef CFStringRef (*CFStrCreate_t)(CFAllocatorRef, const char *, CFStringEncoding, CFAllocatorRef);
    CFStrCreate_t CFStrCreate = dlsym(RTLD_DEFAULT, "CFStringCreateWithCStringNoCopy");
    if (!CFStrCreate) return;

    typedef const void *(*CFDictGet_t)(CFDictionaryRef, const void *);
    CFDictGet_t CFDictGet = dlsym(RTLD_DEFAULT, "CFDictionaryGetValue");
    if (!CFDictGet) return;

    typedef CFTypeID (*CFGetTypeID_t)(CFTypeRef);
    CFGetTypeID_t CFGetTypeID = dlsym(RTLD_DEFAULT, "CFGetTypeID");
    if (!CFGetTypeID) return;

    typedef CFTypeID (*CFStrTypeID_t)(void);
    CFStrTypeID_t CFStrTypeID = dlsym(RTLD_DEFAULT, "CFStringGetTypeID");
    if (!CFStrTypeID) return;

    typedef Boolean (*CFStrGetCStr_t)(CFStringRef, char *, CFIndex, CFStringEncoding);
    CFStrGetCStr_t CFStrGetCStr = dlsym(RTLD_DEFAULT, "CFStringGetCString");
    if (!CFStrGetCStr) return;

    typedef void (*CFRelease_t)(CFTypeRef);
    CFRelease_t CFRelease_fn = dlsym(RTLD_DEFAULT, "CFRelease");
    if (!CFRelease_fn) return;

    // ── Open /System/Library/CoreServices/SystemVersion.plist directly ──
    // Bypasses any hook on [UIDevice systemVersion]
    FILE *f = fopen("/System/Library/CoreServices/SystemVersion.plist", "r");
    if (!f) return;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    if (fsize < 0) { fclose(f); return; }

    rewind(f);
    void *buf = malloc((size_t)fsize);
    if (!buf) { fclose(f); return; }

    if (fread(buf, 1, (size_t)fsize, f) == (size_t)fsize) {
        // Create CFData wrapper (no copy)
        CFDataRef data = CFDataCreate(NULL, buf, fsize, kNull);
        if (data) {
            // Parse plist
            CFPropertyListRef plist = CFPlistNew
                ? ((CFPropertyListRef(*)(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *))CFPlistNew)(NULL, data, 0, NULL, NULL)
                : ((CFPropertyListRef(*)(CFAllocatorRef, CFDataRef, CFOptionFlags, CFStringRef *))CFPlistOld)(NULL, data, 0, NULL);

            if (plist) {
                // Get "ProductVersion" key
                CFStringRef key = CFStrCreate(NULL, "ProductVersion",
                                              kCFStringEncodingUTF8,
                                              (CFAllocatorRef)kNull);
                if (key) {
                    CFStringRef version = (CFStringRef)CFDictGet(plist, key);
                    CFRelease_fn(key);

                    if (version && CFGetTypeID(version) == CFStrTypeID()) {
                        char buf[32] = {0};
                        if (CFStrGetCStr(version, buf, 32, kCFStringEncodingUTF8)) {
                            // Parse "major.minor.patch"
                            sscanf(buf, "%d.%d.%d",
                                   &dword_4F3B990,   // major
                                   &dword_4F3B994,   // minor
                                   &dword_4F3B998);  // patch
                        }
                    }
                }
                CFRelease_fn(plist);
            }
            CFRelease_fn(data);
        }
    }

    free(buf);
    fclose(f);
}

// Why this matters:
//   UIDevice.systemVersion is a common hook target for jailbreak tweaks.
//   By resolving CF functions at runtime (not in imports) and reading the plist
//   directly with fopen, this code is:
//   1. Invisible to import-table analysis
//   2. Immune to [UIDevice systemVersion] hooks
//   If the two version reads disagree → likely hooked UIDevice → JB indicator
