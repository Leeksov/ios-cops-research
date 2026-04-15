// Provisioning Profile Parser — IronSource (APMAEU)
// sub_16FA204 @ 0x16FA204   — build type classifier
// sub_16B6CB0 @ 0x16B6CB0   — plist deserializer
// sub_16B6B68 @ 0x16B6B68   — XML extractor
// sub_16B6AE8 @ 0x16B6AE8   — file reader
// sub_16B6A68 @ 0x16B6A68   — path resolver
// sub_16FA0D8 @ 0x16FA0D8   — dispatch_once wrapper (public API)

// ============================================================
// PATH RESOLVER: sub_16B6A68
// [NSBundle mainBundle] pathForResource:@"embedded" ofType:@"mobileprovision"
// ============================================================
NSString *mobileprovision_path(void)
{
    NSBundle *bundle = [NSBundle mainBundle];
    return [bundle pathForResource:@"embedded" ofType:@"mobileprovision"];
    // Returns nil on App Store builds (file not present)
    // Returns a path on:  dev, ad-hoc, enterprise, TestFlight builds
}

// ============================================================
// FILE READER: sub_16B6AE8
// Reads the .mobileprovision as a UTF-8 string (encoding 5 = NSUTF8StringEncoding)
// ============================================================
NSString *mobileprovision_raw(void)
{
    NSString *path = mobileprovision_path();
    if (!path) return nil;
    return [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
}

// ============================================================
// XML EXTRACTOR: sub_16B6B68
// .mobileprovision is a DER-signed CMS envelope. The plist is
// embedded in plaintext between <plist ...> and </plist>.
// This function strips the binary DER wrapper using NSScanner.
// ============================================================
NSString *mobileprovision_plist_xml(void)
{
    NSString *raw = mobileprovision_raw();
    if (!raw) return nil;

    NSScanner *scanner = [NSScanner scannerWithString:raw];

    // Skip everything before "<plist"
    if (![scanner scanUpToString:@"<plist" intoString:nil]) return nil;

    // Capture "<plist ..." up to and including "</plist>"
    NSString *xmlPart = nil;
    if ([scanner scanUpToString:@"</plist>" intoString:&xmlPart])
        return [NSString stringWithFormat:@"%@</plist>", xmlPart];

    return nil;
}

// ============================================================
// PLIST DESERIALIZER: sub_16B6CB0
// Converts the extracted XML string to an NSDictionary
// ============================================================
NSDictionary *mobileprovision_dict(void)
{
    NSString *xml = mobileprovision_plist_xml();
    if (!xml) return nil;

    NSData *data = [xml dataUsingEncoding:NSISOLatin1StringEncoding]; // encoding 5
    NSError *err = nil;
    return [NSPropertyListSerialization propertyListWithData:data
                                                     options:0
                                                      format:nil
                                                       error:&err];
}

// ============================================================
// BUILD TYPE CLASSIFIER: sub_16FA204
// Called via dispatch_once wrapper sub_16FA0D8 (cached result)
// Stores result code at: *(uint32_t*)(context + 160)
// ============================================================
// Return codes:
//   1 = App Store              (no provisioned devices, not enterprise)
//   2 = Development / Debug    (ProvisionedDevices present + get-task-allow = true)
//   3 = Ad-hoc distribution    (ProvisionedDevices present + get-task-allow = false)
//   4 = Enterprise             (ProvisionsAllDevices = true)
void classify_build_type(context_t *ctx)
{
    if (ctx->build_type != 0) return;  // already classified

    ctx->build_type = 1;  // default: App Store

    NSDictionary *profile = mobileprovision_dict();
    if (!profile) return;  // nil → App Store (file not present)

    // Enterprise check: provisions ALL devices (no UDID list)
    BOOL allDevices = [profile[@"ProvisionsAllDevices"] boolValue];
    if (allDevices) {
        ctx->build_type = 4;  // Enterprise
        return;
    }

    // Dev / Ad-hoc: has a specific device list
    NSArray *provisionedDevices = profile[@"ProvisionedDevices"];
    if (provisionedDevices && provisionedDevices.count > 0) {
        NSDictionary *entitlements = profile[@"Entitlements"];

        // get-task-allow = true → debug/dev signing → debugger allowed
        BOOL getTaskAllow = [entitlements[@"get-task-allow"] boolValue];
        ctx->build_type = getTaskAllow ? 2 : 3;
    }
    // If ProvisionedDevices is empty/nil → stays at 1 (App Store)
}

// Summary of entitlement meanings:
//   ProvisionsAllDevices = true    →  Enterprise (MDM/B2B) distribution
//   ProvisionedDevices   = [UDIDs] →  Ad-hoc or Dev (specific test devices)
//   get-task-allow       = true    →  Debug build (allows debugger attach)
//   get-task-allow       = false   →  Release build (no debugger)
//
// App Store builds have NO embedded.mobileprovision at all.
