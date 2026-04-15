// -[GADCrashReporter storeEnvironmentInfo] @ 0x30b148
// SDK: Google AdMob
// Purpose: Collect crash/environment metadata including a "dev-build" flag.
//          The flag is derived by checking the get-task-allow entitlement
//          inside embedded.mobileprovision.
//
// Key portion extracted — full function also collects OS version, bundle ID,
// SDK version, device model, process name, etc.

// ── Sideload/build-type detection within storeEnvironmentInfo ──────────────
void GADCrashReporter_detectBuildType(GADCrashReporter *self)
{
    NSBundle *bundle = [NSBundle mainBundle];

    // 1. Try to get the mobileprovision URL
    NSURL *mpURL = [bundle URLForResource:@"embedded" withExtension:@"mobileprovision"];
    if (!mpURL) {
        // No mobileprovision → App Store build
        // dev-build key = "0"
        goto store_result_0;
    }

    // 2. Read its raw bytes
    NSError *err = nil;
    NSData *mpData = [NSData dataWithContentsOfURL:mpURL
                                           options:NSDataReadingMappedIfSafe
                                             error:&err];
    if (err) {
        // Log error: "Error reading embedded.mobileprovision: %@"
        GADPostErrorEvent(0, @"Error reading embedded.mobileprovision: %@");
    }

    if (!mpData || mpData.length == 0) {
        goto store_result_0;
    }

    // 3. Search for the byte pattern of the string "get-task-allow"
    //    in the raw DER/CMS binary blob (no plist parsing needed here)
    NSData *needle = [@"get-task-allow" dataUsingEncoding:NSUTF8StringEncoding];
    NSRange needleRange = [mpData rangeOfData:needle
                                      options:0
                                        range:NSMakeRange(0, mpData.length)];

    if (needleRange.location == NSNotFound) {
        // "get-task-allow" key not present → production/release signing
        goto store_result_0;
    }

    // 4. Found the key — now scan for the value.
    //    The plist inside .mobileprovision encodes booleans as <true/> or <false/>.
    //    Scan forward from needleRange looking for up to 3 occurrences of "<"
    //    to find the next XML tag, then extract text up to the 3rd "<" as the value.
    {
        NSUInteger searchFrom = needleRange.location + needleRange.length;
        NSData *openBracket = [@"<" dataUsingEncoding:NSUTF8StringEncoding];

        // Collect up to 3 "<" positions after the key
        NSRange brackets[3];
        int found = 0;
        while (found < 3) {
            NSRange r = [mpData rangeOfData:openBracket
                                    options:0
                                      range:NSMakeRange(searchFrom,
                                                        mpData.length - searchFrom)];
            if (r.location == NSNotFound) break;
            brackets[found++] = r;
            searchFrom = r.location + r.length;
        }

        if (found == 3) {
            // Extract bytes between brackets[1] and brackets[2]
            // This is the XML tag name: "true" or "false"
            NSRange valueRange = NSMakeRange(brackets[1].location,
                                             brackets[2].location - brackets[1].location);
            NSData *valueData = [mpData subdataWithRange:valueRange];
            NSString *valueStr = [[NSString alloc] initWithData:valueData
                                                       encoding:NSUTF8StringEncoding];

            // If the tag contains "true" → get-task-allow is enabled → dev build
            bool isDevBuild = ([valueStr rangeOfString:@"true"].location != NSNotFound);

            // Store in environment dict: key "dev-build", value "1" or "0"
            // → this dict goes into GADIssueHandlerSetEnvironmentInfo()
            envDict[@"dev-build"] = isDevBuild ? @"1" : @"0";
            return;
        }
    }

store_result_0:
    envDict[@"dev-build"] = @"0";
}

// get-task-allow entitlement:
//   true  → Debug/dev build. Debugger can attach. NOT allowed in App Store.
//   false → Release build. Debugger cannot attach.
//
// If "dev-build" = "1" is reported to AdMob's crash reporting service,
// it signals that this is a non-production (sideloaded/dev/ad-hoc) binary.
