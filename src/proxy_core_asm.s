.intel_syntax noprefix
.text

# ============================================================================
#  x86-64 helpers for the VPN kill switch daemon, Windows calling convention.
#
#    integer args : RCX, RDX, R8, R9, then [rsp+40], [rsp+48], ...
#    return value : RAX / EAX
#    volatile     : RAX RCX RDX R8 R9 R10 R11
#    must save    : RBX RBP RDI RSI R12 R13 R14 R15
#
#  Every routine below reads bytes that came off the wire, so every index
#  is checked before it is used. Lengths are loaded with MOVZX, never MOVSX:
#  a 200-byte hostname must not become -56.
# ============================================================================

.global fast_copy_asm
.global asm_dns_skip_name
.global asm_dns_find_a
.global asm_socks_parse

# ----------------------------------------------------------------------------
# void fast_copy_asm(char *dest, const char *src, size_t count)
#   RCX = dest, RDX = src, R8 = count
# ----------------------------------------------------------------------------
fast_copy_asm:
    push    rdi                     # RDI and RSI are non-volatile here,
    push    rsi                     # unlike on the SysV side.

    mov     rdi, rcx
    mov     rsi, rdx
    mov     rcx, r8

    cld
    rep     movsb

    pop     rsi
    pop     rdi
    ret

# ----------------------------------------------------------------------------
# int asm_dns_skip_name(const unsigned char *buf, int len, int off)
#   RCX = buf, EDX = len, R8D = off  ->  EAX = next offset, or -1
# ----------------------------------------------------------------------------
asm_dns_skip_name:
    movsxd  rdx, edx                # len
    movsxd  r8,  r8d                # off
    xor     r9d, r9d                # hop counter, guards against loops

.Lskip_loop:
    test    r8, r8
    js      .Lskip_fail             # negative offset
    cmp     r8, rdx
    jge     .Lskip_fail             # at or past the end
    cmp     r9d, 128
    jge     .Lskip_fail             # too many hops: call it a loop
    inc     r9d

    movzx   eax, byte ptr [rcx + r8]
    test    al, al
    jz      .Lskip_root

    mov     r10d, eax
    and     r10d, 0xC0
    cmp     r10d, 0xC0
    je      .Lskip_ptr

    add     r8, rax                 # skip the label...
    inc     r8                      # ...and its length byte
    jmp     .Lskip_loop

.Lskip_root:
    lea     rax, [r8 + 1]           # the root label closes the name
    ret

.Lskip_ptr:
    lea     rax, [r8 + 2]           # a pointer also ends it
    cmp     rax, rdx
    jg      .Lskip_fail
    ret

.Lskip_fail:
    mov     eax, -1
    ret

# ----------------------------------------------------------------------------
# int asm_dns_find_a(const unsigned char *buf, int len, int off,
#                    int ancount, unsigned int *out)
#   RCX = buf, EDX = len, R8D = off, R9D = ancount, [rsp+40] = out
# ----------------------------------------------------------------------------
asm_dns_find_a:
    mov     r10, [rsp + 40]         # grab arg5 before the stack moves

    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13

    mov     r13, r10                # out
    mov     rbx, rcx                # buf
    movsxd  rsi, edx                # len
    movsxd  rdi, r8d                # off
    movsxd  r12, r9d                # answers left

    sub     rsp, 32                 # shadow space for the call below

    test    r12, r12
    jle     .Lfind_no

.Lfind_loop:
    mov     rcx, rbx                # off = asm_dns_skip_name(buf, len, off)
    mov     edx, esi
    mov     r8d, edi
    call    asm_dns_skip_name
    cmp     eax, 0
    jl      .Lfind_no
    movsxd  rdi, eax

    lea     rax, [rdi + 10]         # fixed part of the record
    cmp     rax, rsi
    jg      .Lfind_no

    movzx   r8d,  byte ptr [rbx + rdi]        # type
    shl     r8d, 8
    movzx   r9d,  byte ptr [rbx + rdi + 1]
    or      r8d, r9d

    movzx   r10d, byte ptr [rbx + rdi + 8]    # rdlength
    shl     r10d, 8
    movzx   r11d, byte ptr [rbx + rdi + 9]
    or      r10d, r11d

    add     rdi, 10

    movsxd  r11, r10d               # rdlength is unsigned, so never negative
    lea     rax, [rdi + r11]
    cmp     rax, rsi
    jg      .Lfind_no

    cmp     r8d, 1                  # type A?
    jne     .Lfind_next
    cmp     r10d, 4                 # exactly four bytes of address?
    jne     .Lfind_next

    mov     eax, dword ptr [rbx + rdi]        # already in network order
    mov     dword ptr [r13], eax
    mov     eax, 1
    jmp     .Lfind_done

.Lfind_next:
    add     rdi, r11                # CNAME and friends: keep walking
    dec     r12
    jg      .Lfind_loop

.Lfind_no:
    xor     eax, eax

.Lfind_done:
    add     rsp, 32
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

# ----------------------------------------------------------------------------
# int asm_socks_parse(const unsigned char *buf, int have, SocksReq *out)
#   RCX = buf, EDX = have, R8 = out
#   ->  1 parsed, 0 need more bytes, -1 malformed / refused
#
#   SocksReq: atyp +0, addrOff +4, addrLen +8, port +12, total +16
# ----------------------------------------------------------------------------
asm_socks_parse:
    movsxd  rdx, edx                # have

    cmp     rdx, 5
    jl      .Lsocks_more            # cannot even see the address type yet

    movzx   eax, byte ptr [rcx]     # VER
    cmp     eax, 5
    jne     .Lsocks_bad

    movzx   eax, byte ptr [rcx + 1] # CMD: CONNECT only
    cmp     eax, 1
    jne     .Lsocks_bad

    movzx   r9d, byte ptr [rcx + 3] # ATYP

    cmp     r9d, 1
    je      .Lsocks_v4
    cmp     r9d, 3
    je      .Lsocks_domain
    jmp     .Lsocks_bad             # 4 (IPv6) is refused, never tunnelled

.Lsocks_v4:
    mov     r10d, 10                # total
    mov     r11d, 4                 # addrOff
    mov     eax,  4                 # addrLen
    jmp     .Lsocks_have

.Lsocks_domain:
    movzx   eax, byte ptr [rcx + 4] # unsigned: 200 stays 200, not -56
    test    eax, eax
    jz      .Lsocks_bad             # empty hostname
    lea     r10d, [rax + 7]         # 4 + 1 + len + 2
    mov     r11d, 5                 # addrOff, addrLen already in EAX

.Lsocks_have:
    movsxd  r10, r10d
    cmp     rdx, r10
    jl      .Lsocks_more

    mov     dword ptr [r8],      r9d    # atyp
    mov     dword ptr [r8 + 4],  r11d   # addrOff
    mov     dword ptr [r8 + 8],  eax    # addrLen
    mov     dword ptr [r8 + 16], r10d   # total

    movzx   eax, byte ptr [rcx + r10 - 2]   # port, big endian
    shl     eax, 8
    movzx   r9d, byte ptr [rcx + r10 - 1]
    or      eax, r9d
    test    eax, eax
    jz      .Lsocks_bad                     # port 0 means nothing
    mov     dword ptr [r8 + 12], eax

    mov     eax, 1
    ret

.Lsocks_more:
    xor     eax, eax
    ret

.Lsocks_bad:
    mov     eax, -1
    ret
