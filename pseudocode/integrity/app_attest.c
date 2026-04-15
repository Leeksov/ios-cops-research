// App Attest (DeviceCheck) — full flow
// Swift async functions, compiled with il2cpp
// Framework: DeviceCheck.framework (_OBJC_CLASS_$_DCAppAttestService)

// ============================================================
// ENTRY POINT: sub_46080 @ 0x46080
// Checks device support, starts key generation flow
// ============================================================
void sub_46080(void)  // async Swift task
{
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    BOOL supported = [svc isSupported];
    [svc release];

    if (!supported) {
        dword_4A46660 = -1;       // status: not supported
        byte_4F3BC6D  = 0;        // clear in-progress flag
        return;
    }

    // Allocate Swift task, call sub_4557C (shim → sub_45594)
    sub_4557C(priority);
}


// ============================================================
// KEY LOAD/GENERATE: sub_45594 @ 0x45594
// Loads cached key from disk, or generates a new one
// ============================================================
void sub_45594(void)  // async Swift task (swift_continuation_*)
{
    // Get Application Support directory
    NSArray *urls = [[NSFileManager defaultManager]
                     URLsForDirectory:NSApplicationSupportDirectory
                            inDomains:NSUserDomainMask];
    if (urls.count == 0) {
        throw UserKeyError(-16);
    }

    NSURL *base = urls[0];
    NSURL *keyURL = [base URLByAppendingPathComponent:@"attestKeyId"];
    NSString *keyPath = keyURL.path;

    if ([[NSFileManager defaultManager] fileExistsAtPath:keyPath]) {
        // Load existing key from disk (cached)
        NSString *keyId = [NSString stringWithContentsOfURL:keyURL
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
        // → proceed to sub_4618C (attestation)
        return;
    }

    // File not found → generate new key
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];

    // Async call with continuation
    [svc generateKeyWithCompletionHandler:^(NSString *keyId, NSError *error) {
        // sub_45D48: completion handler
        if (error) {
            swift_continuation_throwingResumeWithError(/* UserKeyError */);
            return;
        }
        // Bridge NSString → Swift String, resume continuation
        swift_continuation_throwingResume(/* keyId as Swift String */);
    }];

    await_continuation();  // swift_continuation_await

    // sub_459F4: after generateKey returns
    if (keyId != nil) {
        sub_45A50();  // save key to disk
    } else {
        throw UserKeyError(-18);  // sub_45C30
    }
}

// sub_45A50 @ 0x45A50: save key to disk
void sub_45A50(void)
{
    // Write keyId to <AppSupport>/attestKeyId with UTF-8 encoding, atomically
    // StringProtocol.write(to: keyURL, atomically: true, encoding: .utf8)
}


// ============================================================
// ATTEST KEY: sub_46200 @ 0x46200
// Called after key is available
// ============================================================
void sub_46200(void)  // async Swift task
{
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    NSString *keyId = /* bridged from Swift */;

    // Compute SHA256 of client data
    // sub_48150 / sub_47B00: feed data into SHA256
    SHA256Digest digest = SHA256.finalize();
    NSData *clientDataHash = /* Data from digest */.bridgeToObjectiveC();

    // Async attest call
    [svc attestKey:keyId
   clientDataHash:clientDataHash
 completionHandler:^(NSData *attestation, NSError *error) {
        // sub_46D18: completion handler
        if (error) {
            swift_continuation_throwingResumeWithError(error);
            return;
        }
        // Bridge NSData → Swift Data, resume
        swift_continuation_throwingResume(/* attestation as Swift Data */);
    }];

    await_continuation();  // swift_continuation_await

    // sub_46464: after attestKey returns
    if (error) {
        sub_466D0();  // error path
    } else {
        sub_464C0();  // success path
    }
}

// sub_464C0 @ 0x464C0: SUCCESS
void sub_464C0(void)
{
    xmmword_4A46670 = attestationData;  // store result (Swift Data, 16 bytes)
    dword_4A46660   = 0;                // status: SUCCESS
    byte_4F3BC6D    = 0;                // clear in-progress
}

// sub_466D0 @ 0x466D0: ERROR
void sub_466D0(void)
{
    if (error is UserKeyError) {
        dword_4A46660 = error.rawValue;  // store error code
    } else {
        dword_4A46660 = -2;              // unknown error
    }
    byte_4F3BC6D = 0;
}


// ============================================================
// EXPORT ASSERTION: sub_471A0 @ 0x471A0
// Synchronous wrapper — returns base64-encoded assertion as C string
// Caller must free() the returned string
// ============================================================
char *sub_471A0(int priority)
{
    DCAppAttestService *svc = [[DCAppAttestService sharedService] retain];
    if (![svc isSupported]) {
        [svc release];
        return NULL;
    }
    [svc release];

    // Allocate result holder
    SwiftObject *result = swift_allocObject(/* ... */);
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    // Spawn async task (sub_46DD8)
    // References @rpath/FirebaseCore.framework → likely Firebase App Check integration
    swift_task_create(priority, /* closure with keyId */, result_object);

    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

    // Check result
    if (result->data != NULL) {
        // sub_46814: convert key string → Data (UTF-8 bytes)
        Data keyData = sub_46814(keyString);

        // Base64 encode
        String b64 = keyData.base64EncodedString(options: 0);

        // Get C string
        const char *cstr = b64.utf8CString;
        char *output = strdup(cstr + 32);  // skip Swift string header

        swift_release(result);
        [sem release];
        return output;  // caller must free()
    }

    swift_release(result);
    [sem release];
    return NULL;
}


// ============================================================
// Global state flags
// ============================================================
// dword_4A46660:  attestation status
//   0  = success
//  -1  = device does not support App Attest
//  -2  = unknown error
//  other = UserKeyError.rawValue
//
// xmmword_4A46670: attestation result Data (16 bytes, Swift)
// byte_4F3BC6D:   in-progress flag (1=busy, 0=done)
