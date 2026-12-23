; PT_INTERP loading and mapping. Also a bit confusing, heavily commented for my
; own sake
; Map its PT_LOAD segments, jump to its entry point, and let it do the rest
loadInterp:
    ; PT_INTERP is just another ET_DYN, only this one gets to take over
    lea rsi, [dbgLoadInterpMsg]
    mov rdx, dbgLoadInterpMsgLen
    call debugWrite                                         ; gated on HALFEXEC_DEBUG at runtime and preserves every register, safe to sprinkle in without clobber bookkeeping
    mov rdi, [interpPathPtr]                                ; path string was already resolved out of the target's phdrs earlier
    test rdi, rdi
    jz unsupportedInterp                                    ; a null path here means no PT_INTERP was ever recorded
    lea rbx, [interpStat]
    call stageFile
    test rax, rax
    js unsupportedInterp                                    ; no interpreter means no way to run a dynamically linked binary, this is fatal
    mov [interpBuffer], rax
    mov rsi, rax
    lea rdi, [interpEhdr]
    mov ecx, sizeof.EHDR
    rep movsb
    cmp [interpEhdr.magic], 0x464c457f                      ; 0x464c457f is ".ELF" read as a little endian dword
    jne invalidElf
    cmp [interpEhdr.class], ELFCLASS64                      ; only 64 bit ELF is supported, a 32 bit ld.so needs a different loader entirely
    jne invalidArch
    cmp [interpEhdr.data], ELFDATA2LSB                      ; big-endian ELF isn't something worth expecting on x64
    jne invalidElf
    cmp word [interpEhdr.machine], EM_X86_64                ; rules out a other arch interpreter
    jne invalidArch
    cmp dword [interpEhdr.version], EV_CURRENT              ; effectively always 1, but a mismatch usually means a corrupt or handcrafted header
    jne invalidElf
    cmp word [interpEhdr.type], ET_DYN                      ; a real ld.so is always position independent, ET_EXEC would be nonsense here
    jne unsupportedInterp
    ; If these do not match, we are done here.
    cmp word [interpEhdr.ehsize], sizeof.EHDR                 ; mismatch would mean a foreign or corrupt ELF header size
    jne invalidLayout
    cmp word [interpEhdr.phentsize], sizeof.PHDR              ; a mismatch here would mean our PHDR struct layout doesn't match what's on disk
    jne invalidLayout
    CHECK_PHDR_TABLE interpEhdr, [interpStat.st_size], invalidLayout ; both passes below read phdrs straight out of interpBuffer

    ; Find the whole PT_LOAD span, then reserve one bias window and map into it
    mov qword [interpImageMinVaddr], -1                     ; -1 sentinel so the first PT_LOAD always wins the min comparison below
    mov qword [interpImageMaxVaddr], 0                      ; zero is a safe low start, every real vaddr will land higher
    mov rbx, [interpBuffer]
    add rbx, [interpEhdr.phoff]                             ; rbx now walks the raw phdr table inside the staging buffer, not the mapped image
    xor ecx, ecx
    movzx ecx, word [interpEhdr.phnum]                      ; phnum bounds both this scan pass and the mapping pass below, they share the same count
    .scanInterpLoop:
        test rcx, rcx
        jz .scanInterpDone
        mov rsi, rbx
        lea rdi, [phdr]                                    ; phdr is one shared scratch struct, reused each iteration since only one entry is needed at a time
        push rcx                                            ; rep movsb below needs its own count in rcx, save the real loop counter first
        mov ecx, sizeof.PHDR
        rep movsb
        pop rcx
        cmp dword [phdr.type], PT_LOAD                      ; PT_NOTE, PT_GNU_STACK and the rest don't factor into the load span at all
        jne .scanInterpNext
        cmp qword [phdr.memsz], 0                           ; a zero sized PT_LOAD contributes nothing to the span, some linkers emit these
        je .scanInterpNext
        ; page align this segment
        mov rax, [phdr.vaddr]
        and rax, -PAGE_SIZE
        mov rdx, [phdr.vaddr]
        add rdx, [phdr.memsz]
        add rdx, PAGE_SIZE - 1
        and rdx, -PAGE_SIZE
        UPDATE_LOAD_SPAN rax, rdx, interpImageMinVaddr, interpImageMaxVaddr
        .scanInterpNext:
        movzx rax, word [interpEhdr.phentsize]              ; the authoritative per entry stride, not sizeof.PHDR, in case of extra vendor fields on disk
        add rbx, rax
        dec rcx
        jmp .scanInterpLoop
    .scanInterpDone:
    mov rax, [interpImageMinVaddr]
    cmp rax, -1                                             ; sentinel never got overwritten means we found no PT_LOAD at all
    je invalidElf
    mov rdx, [interpImageMaxVaddr]
    sub rdx, rax
    mov [interpImageSpanSize], rdx                          ; length of the single anonymous reservation made below
    ; Reserve the entire PT_LOAD span first and derive the interpreter load
    ; bias from that reservation
    xor rdi, rdi                                            ; let the kernel pick the address, we only care about the size right now
    mov rsi, [interpImageSpanSize]
    mov rdx, PROT_READ or PROT_WRITE                        ; permissions barely matter here, every byte gets its own mapping and protection below
    mov r10, MAP_PRIVATE or MAP_ANON
    mov r8, -1                                              ; fd is ignored for an anonymous mapping, this is only a placeholder reservation
    xor r9, r9
    mov rax, SYS_MMAP
    syscall
    test rax, rax
    js mmapFailed
    mov rdx, [interpImageMinVaddr]
    sub rax, rdx                                          ; this delta is the load bias, add it to every raw vaddr from the interpreter's phdrs to get a real address
    mov [interpBaseAddr], rax
    lea rsi, [dbgInterpBaseMsg]
    mov rdx, dbgInterpBaseMsgLen
    mov rax, [interpBaseAddr]
    call debugPrintHexLine                                  ; only fires with HALFEXEC_DEBUG set
    ; Map every interpreter PT_LOAD into the reserved span
    mov r12, [interpBuffer]
    mov r13, [interpBaseAddr]
    mov rbx, [interpBuffer]
    add rbx, [interpEhdr.phoff]
    xor ecx, ecx
    movzx ecx, word [interpEhdr.phnum]
    .mapInterpLoop:
        test rcx, rcx
        jz .mapInterpDone
        mov rsi, rbx
        lea rdi, [phdr]
        push rcx
        mov ecx, sizeof.PHDR
        rep movsb
        pop rcx
        cmp dword [phdr.type], PT_LOAD                      ; second pass over the same phdrs, this time actually mapping instead of just measuring
        jne .mapInterpNext
        cmp qword [phdr.memsz], 0                           ; same zero sized segment skip as the scan pass above
        je .mapInterpNext
        CHECK_PT_LOAD [interpStat.st_size], invalidSegment  ; the copy below trusts offset/filesz, so they must stay inside interpBuffer
        push rcx
        call mapSegment
        pop rcx
        .mapInterpNext:
        movzx rax, word [interpEhdr.phentsize]
        add rbx, rax
        dec rcx
        jmp .mapInterpLoop
    .mapInterpDone:
    jmp prepareStackImage
