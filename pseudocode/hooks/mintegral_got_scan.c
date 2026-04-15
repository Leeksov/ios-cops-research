// _mtg_t_s @ 0x806EF8  (Mintegral SDK — obfuscated name)
// sub_806FC8 @ 0x806FC8  (per-image callback)
// Purpose: Monitor all loaded dylibs, scan their GOT for modifications
// Historically flagged as spyware (Snyk/Kochava, 2020)

// ============================================================
// REGISTRATION: _mtg_t_s
// ============================================================
int mtg_t_s(const void *patterns, size_t count)
{
    // Allocate watcher node
    struct mtg_watcher *node = malloc(sizeof(struct mtg_watcher));
    if (!node) return -1;

    // Copy pattern list
    node->patterns = malloc(24 * count);
    if (!node->patterns) { free(node); return -1; }
    memcpy(node->patterns, patterns, 24 * count);
    node->count = count;

    // Insert into global linked list
    node->next = qword_4DD67F0;
    qword_4DD67F0 = (uintptr_t)node;

    if (node->next) {
        // Already have other watchers — scan existing images immediately
        uint32_t n = _dyld_image_count();
        for (uint32_t i = 0; i < n; i++) {
            const mach_header *hdr   = _dyld_get_image_header(i);
            intptr_t           slide = _dyld_get_image_vmaddr_slide(i);
            sub_806FC8(hdr, slide);
        }
    } else {
        // First watcher — register for future image loads
        _dyld_register_func_for_add_image(sub_806FC8);
    }

    return 0;
}

// ============================================================
// PER-IMAGE CALLBACK: sub_806FC8
// Called for every dylib that is loaded (including at startup)
// ============================================================
void sub_806FC8(const mach_header *hdr, intptr_t slide)
{
    Dl_info info;
    if (!dladdr(hdr, &info)) return;

    // Parse Mach-O load commands
    struct segment_command *text_seg  = NULL;
    struct segment_command *link_seg  = NULL;  // __LINKEDIT
    struct dysymtab_command *dysymtab = NULL;

    uint32_t ncmds = hdr->ncmds;
    struct load_command *lc = (struct load_command *)((char *)hdr + 32 /*64-bit*/);

    for (uint32_t i = 0; i < ncmds; i++) {
        switch (lc->cmd) {
            case LC_SEGMENT_64:   // 25
                if (strcmp(((struct segment_command_64 *)lc)->segname, "__LINKEDIT") == 0)
                    link_seg = lc;
                break;
            case LC_SEGMENT:      // 2
                text_seg = lc;
                break;
            case LC_DYSYMTAB:     // 11
                dysymtab = lc;
                break;
        }
        lc = (struct load_command *)((char *)lc + lc->cmdsize);
    }

    if (!text_seg || !dysymtab || !link_seg || !dysymtab->nindirectsyms)
        return;

    // Compute virtual addresses
    uintptr_t linkedit_base = link_seg->vmaddr + slide - link_seg->fileoff;
    uintptr_t symtab_base   = text_seg->vmaddr + slide;
    uintptr_t strtab_base   = text_seg->vmaddr + slide;

    // Walk __DATA / __DATA_CONST sections
    struct segment_command_64 *seg = (struct segment_command_64 *)((char *)hdr + 32);
    for (uint32_t i = 0; i < ncmds; i++) {
        if (seg->cmd == LC_SEGMENT_64 &&
            (strcmp(seg->segname, "__DATA") == 0 ||
             strcmp(seg->segname, "__DATA_CONST") == 0))
        {
            struct section_64 *sect = (struct section_64 *)((char *)seg + sizeof(*seg));
            for (uint32_t j = 0; j < seg->nsects; j++) {
                // Section types: 6 = S_LAZY_SYMBOL_POINTERS
                //                7 = S_NON_LAZY_SYMBOL_POINTERS
                uint8_t section_type = sect->flags & 0xFF;
                if (section_type == 7 || section_type == 6) {
                    // sub_8071A8: compare GOT entries against known patterns
                    sub_8071A8(qword_4DD67F0, sect, slide,
                               linkedit_base + symtab_base,
                               linkedit_base + strtab_base,
                               linkedit_base + dysymtab->indirectsymoff);
                }
                sect++;
            }
        }
        seg = (struct segment_command_64 *)((char *)seg + seg->cmdsize);
    }
}

// What this actually does:
// Mintegral registers a callback that fires for EVERY loaded dylib.
// It scans the GOT (Global Offset Table) of each image looking for
// specific symbol addresses (stored in `patterns`). This allows it to:
// 1. Detect if its own functions have been hooked/replaced
// 2. Potentially intercept function pointers in other libraries
// This behavior was reported as malicious in 2020 (Kochava/Snyk report).
