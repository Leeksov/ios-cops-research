// gadjs_fua @ 0x244BCC
// Name decoded: GAD JailBreak Survey — File URL Access
// SDK: Google AdMob
// Input: comma-delimited path string (after RC4 decryption)

int gadjs_fua(const char *paths_str)
{
    if (!paths_str || !*paths_str)
        return -1;

    char *copy = strdup(paths_str);
    char *save = NULL;
    int total = 0, found = 0;

    // Split by comma delimiter (ptr_asc_401C2BA = ",")
    for (const char *token = strtok_r(copy, ",", &save);
         token != NULL;
         token = strtok_r(NULL, ",", &save))
    {
        total++;
        if (access(token, F_OK) != -1)   // file exists?
            found++;
    }

    free(copy);
    return (total > 0) ? found : -1;
    // Returns: -1 = empty list, 0 = none found, >0 = JB detected
}


// gadjs_gjbs @ 0x23DF70
// Name decoded: GAD JailBreak Survey — Get JailBreak Status
// SDK: Google AdMob
// Result cached in dword_4A4B528

int gadjs_gjbs(void)
{
    if (dword_4A4B528 == -1) {  // not yet initialized
        // Decrypt JB path list with RC4
        // key="7a8f7h58", encrypted at 0x3f1c563
        // Decrypted (26 paths, comma-separated):
        //   /bin/bash, /usr/sbin/sshd, /Applications/Cydia.app, ...
        //   (see strings/jailbreak_paths.txt for full list)
        size_t len = strlen(ptr_a65738dd3f0325d[0]);
        const char *paths = gasf("7a8f7h58", 8, ptr_a65738dd3f0325d[0], len, 0);

        int count = gadjs_fua(paths);
        ggs_gad_fds(paths);  // free

        if (count > 0)
            dword_4A4B528 = 1;   // JAILBROKEN
        else if (count == 0)
            dword_4A4B528 = 0;   // CLEAN
        // count == -1 (empty) → stays -1
    }

    return dword_4A4B528;  // 0=clean, 1=jailbroken
}


// ============================================================
// RC4 encryption details (gasf case 0)
// ============================================================
//
// gasf(key, key_len, hex_data, hex_len, mode=0):
//   1. unhex: sub_247728(hex_data, hex_len/2) → binary bytes
//   2. RC4 decrypt: sub_2474F0(key, key_len, bytes, len, 1)
//   3. free intermediate buffer
//   4. return null-terminated decrypted string
//
// sub_2474F0 implements RC4:
//   - KSA: initialize S[256], mix with key bytes
//   - PRGA: for each byte, XOR with keystream byte
//   - S-box swap: v10[(v11+1)] swap logic visible in decompiler
