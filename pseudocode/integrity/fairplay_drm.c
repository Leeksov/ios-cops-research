// sub_18AC88 @ 0x18AC88
// Purpose: Check if the main executable is FairPlay-encrypted
// Output:  byte_4DCC080 = 1 if encrypted (App Store / TestFlight), 0 if not
// Called by: IronSource APM (performance measurement) @ 0x18A030

void sub_18AC88(id caller)
{
    uint32_t image_count = _dyld_image_count();
    if (image_count == 0) {
        byte_4DCC080 = 0;
        return;
    }

    // Find the main executable (MH_EXECUTE = filetype 2)
    for (uint32_t i = 0; i < image_count; i++) {
        const struct mach_header *hdr = _dyld_get_image_header(i);
        if (!hdr || hdr->filetype != MH_EXECUTE /* 2 */)
            continue;

        // Walk load commands
        uint32_t offset = (hdr->magic == MH_MAGIC_64) ? 32 : 28;
        struct load_command *lc = (struct load_command *)((char *)hdr + offset);

        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            uint32_t cmd = lc->cmd;

            bool is_enc_info = false;
            if (hdr->magic == MH_MAGIC_64 && cmd == LC_ENCRYPTION_INFO_64 /* 44 */)
                is_enc_info = true;
            else if (cmd == LC_ENCRYPTION_INFO /* 33 */)
                is_enc_info = true;

            if (is_enc_info) {
                // struct encryption_info_command:
                //   uint32_t cmd, cmdsize, cryptoff, cryptsize, cryptid
                // cryptid offset = +16 (index 4)
                uint32_t cryptid = ((uint32_t *)lc)[4];
                byte_4DCC080 = (cryptid != 0) ? 1 : 0;
                return;
            }

            lc = (struct load_command *)((char *)lc + lc->cmdsize);
        }
        break;
    }

    byte_4DCC080 = 0;
}

// Interpretation:
//   byte_4DCC080 == 1  → FairPlay encrypted → legitimate App Store/TF build
//   byte_4DCC080 == 0  → Not encrypted → sideload / jailbreak / cracked build
