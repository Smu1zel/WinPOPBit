/*
 * Windows 11 27H2 build 29712 SSSE3/SSE4.1 emulation stubs.
 *
 * These 55 stubs are a build-specific artifact recovered from the old PR's
 * src/asm/ssse3_sse41.s + blobs/ssse3_sse41.bin.  The original generator
 * (build.py) was not committed, but the stub bodies are position-exact for
 * the fixed 29712 kernel and are embedded here byte-for-byte.
 *
 * The only rewrite needed for GNU as is turning the 55 exit placeholders
 * (`jmp 0x11223344`) into explicit E9 + rel32 bytes; the .popf operation
 * fills each rel32 with the matching site-end RVA.
 */
.intel_syntax noprefix
.code64
.text

# ssse3_sse41.s
# 
# 55 stubs in 4 fragments, 8413 bytes
# 
# Fragment bases (RVA).  Each stub is assembled for the exact address
# shown: the trailing `jmp` is a relative displacement and the
# pmaddubsw stubs reach their constant with a rip-relative lea.
# fragment 0 : 0x00748D40 .. 0x00748EAE
# fragment 1 : 0x00C4B080 .. 0x00C4BEAE
# fragment 2 : 0x00C4C0C0 .. 0x00C4CFC8
# fragment 3 : 0x00C4D140 .. 0x00C4D379
# 
# Rebuild everything with:  python build.py ntoskrnl.exe
# 
# Load-bearing details:
# * generic pshufb has NO forward branch (keystone drops @@ labels and
# cannot resolve forward jumps, silently collapsing the loop to one
# iteration and leaving output bytes 1..15 stale);
# * movzx esi / xor edi clobber RSI / RDI, saved and restored because
# LZ4's caller uses RSI as a bound immediately before the stub;
# * source snapshot [rsp+0x40] and destination [rsp+0x60] are separate;
# * ptest writes CF/PF/AF/ZF/SF/OF into the saved RFLAGS instead of
# leaving CF=0 where ptest requires 1;
# * popcnt leaves PF equal to the parity of the result, POPCNT clears it.


# ========================================================================
# [  0] frag 0  0x00748D60..0x00748DE9  pshufb       site 0x0038B959 -> 0x0038B963
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm0
movdqu [rsp+16], xmm1
movdqu [rsp+64], xmm0
movdqu xmm1, xmmword ptr [rdx + rcx*8 + 0x3bae0]
movdqu [rsp+80], xmm1
xor  eax, eax
.L0_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L0_shuffle_top
movdqu xmm1, [rsp+16]
movdqu xmm0, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  1] frag 0  0x00748DF0..0x00748E4E  pshufb       site 0x00567FE1 -> 0x00567FEA
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm2
movdqa xmm0, xmm1
movdqa xmm2, xmm0
psllw  xmm0, 8
psrlw  xmm2, 8
por    xmm0, xmm2
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm2, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  2] frag 0  0x00748E50..0x00748EAE  pshufb       site 0x00567FEA -> 0x00567FF3
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
movdqa xmm0, xmm2
movdqa xmm1, xmm0
psllw  xmm0, 8
psrlw  xmm1, 8
por    xmm0, xmm1
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm1, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm2, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  3] frag 1  0x00C4B080..0x00C4B0DE  pshufb       site 0x00568009 -> 0x00568012
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
movdqa xmm0, xmm3
movdqa xmm1, xmm0
psllw  xmm0, 8
psrlw  xmm1, 8
por    xmm0, xmm1
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm1, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  4] frag 1  0x00C4B0E0..0x00C4B13E  pshufb       site 0x00568020 -> 0x00568029
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm4
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
movdqa xmm0, xmm4
movdqa xmm1, xmm0
psllw  xmm0, 8
psrlw  xmm1, 8
por    xmm0, xmm1
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm1, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm4, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  5] frag 1  0x00C4B140..0x00C4B19E  pshufb       site 0x00569B6B -> 0x00569B74
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm4
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
movdqa xmm0, xmm4
movdqa xmm1, xmm0
psllw  xmm0, 8
psrlw  xmm1, 8
por    xmm0, xmm1
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm1, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm4, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  6] frag 1  0x00C4B1A0..0x00C4B1FE  pshufb       site 0x00569B88 -> 0x00569B91
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm2
movdqa xmm0, xmm1
movdqa xmm2, xmm0
psllw  xmm0, 8
psrlw  xmm2, 8
por    xmm0, xmm2
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm2, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  7] frag 1  0x00C4B200..0x00C4B25E  pshufb       site 0x00569B9D -> 0x00569BA6
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
movdqa xmm0, xmm3
movdqa xmm1, xmm0
psllw  xmm0, 8
psrlw  xmm1, 8
por    xmm0, xmm1
pshuflw xmm0, xmm0, 0xB1
pshufhw xmm0, xmm0, 0xB1
movdqu [rsp+48], xmm0
movdqu xmm1, [rsp+32]
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  8] frag 1  0x00C4B260..0x00C4B2C7  pshufb       site 0x00569BC5 -> 0x00569BCE
# ========================================================================
pushfq
sub  rsp, 152
movdqu [rsp], xmm0
movdqu [rsp+16], xmm14
movdqu [rsp+32], xmm2
movdqa xmm14, xmm0
movdqa xmm2, xmm14
psllw  xmm14, 8
psrlw  xmm2, 8
por    xmm14, xmm2
pshuflw xmm14, xmm14, 0xB1
pshufhw xmm14, xmm14, 0xB1
movdqu [rsp+48], xmm14
movdqu xmm2, [rsp+32]
movdqu xmm14, [rsp+16]
movdqu xmm0, [rsp+48]
add  rsp, 152
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [  9] frag 1  0x00C4B2D0..0x00C4B313  pshufb       site 0x0060E7F8 -> 0x0060E801
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm0
movdqu [rsp+16], xmm14
movdqa xmm14, xmm0
punpcklbw xmm14, xmm14
punpcklbw xmm14, xmm14
punpcklbw xmm14, xmm14
movdqu [rsp+32], xmm14
movdqu xmm14, [rsp+16]
movdqu xmm0, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 10] frag 1  0x00C4B320..0x00C4B3A4  pshufb       site 0x0060E8F5 -> 0x0060E8FA
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm0
movdqu [rsp+16], xmm1
movdqu [rsp+64], xmm0
movdqu xmm1, xmmword ptr [rdx]
movdqu [rsp+80], xmm1
xor  eax, eax
.L10_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L10_shuffle_top
movdqu xmm1, [rsp+16]
movdqu xmm0, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 11] frag 1  0x00C4B3B0..0x00C4B435  pshufb       site 0x0060E8FA -> 0x0060E900
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm1
movdqu xmm0, xmmword ptr [rdx + 0x10]
movdqu [rsp+80], xmm0
xor  eax, eax
.L11_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L11_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 12] frag 1  0x00C4B440..0x00C4B4C5  pshufb       site 0x0060E900 -> 0x0060E906
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm2
movdqu xmm0, xmmword ptr [rdx + 0x20]
movdqu [rsp+80], xmm0
xor  eax, eax
.L12_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L12_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm2, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 13] frag 1  0x00C4B4D0..0x00C4B555  pshufb       site 0x0060E906 -> 0x0060E90C
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm3
movdqu xmm0, xmmword ptr [rdx + 0x30]
movdqu [rsp+80], xmm0
xor  eax, eax
.L13_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L13_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 14] frag 1  0x00C4B560..0x00C4B5E4  pshufb       site 0x0060E9F6 -> 0x0060E9FB
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm1
movdqu xmm0, xmm0
movdqu [rsp+80], xmm0
xor  eax, eax
.L14_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L14_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 15] frag 1  0x00C4B5F0..0x00C4B674  pshufb       site 0x0060EA18 -> 0x0060EA1D
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm2
movdqu xmm0, xmm3
movdqu [rsp+80], xmm0
xor  eax, eax
.L15_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L15_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm2, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 16] frag 1  0x00C4B680..0x00C4B704  pshufb       site 0x0060EA2F -> 0x0060EA34
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm1
movdqu xmm0, xmm3
movdqu [rsp+80], xmm0
xor  eax, eax
.L16_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L16_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 17] frag 1  0x00C4B710..0x00C4B794  pshufb       site 0x0060EA34 -> 0x0060EA39
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm6
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm6
movdqu xmm0, xmm3
movdqu [rsp+80], xmm0
xor  eax, eax
.L17_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L17_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm6, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 18] frag 1  0x00C4B7A0..0x00C4B824  pshufb       site 0x0060EA55 -> 0x0060EA5A
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm3
movdqu xmm0, xmm4
movdqu [rsp+80], xmm0
xor  eax, eax
.L18_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L18_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 19] frag 1  0x00C4B830..0x00C4B8B4  pshufb       site 0x0060EA89 -> 0x0060EA8E
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqu [rsp+64], xmm5
movdqu xmm0, xmm4
movdqu [rsp+80], xmm0
xor  eax, eax
.L19_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L19_shuffle_top
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 20] frag 1  0x00C4B8C0..0x00C4B949  pshufb       site 0x00652926 -> 0x00652930
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm0
movdqu [rsp+16], xmm1
movdqu [rsp+64], xmm0
movdqu xmm1, xmmword ptr [rcx + rax*8 + 0x3bae0]
movdqu [rsp+80], xmm1
xor  eax, eax
.L20_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L20_shuffle_top
movdqu xmm1, [rsp+16]
movdqu xmm0, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 21] frag 1  0x00C4B950..0x00C4B9D9  pshufb       site 0x0070669B -> 0x007066A5
# ========================================================================
push rax
push rcx
push rdx
push rsi
push rdi
pushfq
sub  rsp, 160
mov qword ptr [rsp+32], rsi
mov qword ptr [rsp+40], rdi
movdqu [rsp], xmm0
movdqu [rsp+16], xmm1
movdqu [rsp+64], xmm0
movdqu xmm1, xmmword ptr [rcx + rax*8 + 0x3bae0]
movdqu [rsp+80], xmm1
xor  eax, eax
.L21_shuffle_top:
movzx ecx, byte ptr [rsp+rax+80]
mov   edx, ecx
and   edx, 0x0F
movzx esi, byte ptr [rsp+rdx+64]
and   ecx, 0x80
xor   edi, edi
test  ecx, ecx
cmovne esi, edi
mov   byte ptr [rsp+rax+96], sil
inc   eax
cmp   eax, 16
jb    .L21_shuffle_top
movdqu xmm1, [rsp+16]
movdqu xmm0, [rsp+96]
mov   rsi, qword ptr [rsp+32]
mov   rdi, qword ptr [rsp+40]
add   rsp, 160
popfq
pop   rdi
pop   rsi
pop   rdx
pop   rcx
pop   rax
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 22] frag 1  0x00C4B9E0..0x00C4BA1E  palignr      site 0x00568048 -> 0x0056804E
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm3
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 23] frag 1  0x00C4BA20..0x00C4BA5E  palignr      site 0x005680CE -> 0x005680D4
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqa xmm0, xmm4
psrldq xmm0, 4
pslldq xmm1, 12
por    xmm1, xmm0
movdqu [rsp+32], xmm1
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 24] frag 1  0x00C4BA60..0x00C4BA9E  palignr      site 0x005680FF -> 0x00568105
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqa xmm0, xmm5
psrldq xmm0, 4
pslldq xmm2, 12
por    xmm2, xmm0
movdqu [rsp+32], xmm2
movdqu xmm0, [rsp+16]
movdqu xmm2, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 25] frag 1  0x00C4BAA0..0x00C4BADE  palignr      site 0x0056812C -> 0x00568132
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqa xmm0, xmm1
psrldq xmm0, 4
pslldq xmm3, 12
por    xmm3, xmm0
movdqu [rsp+32], xmm3
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 26] frag 1  0x00C4BAE0..0x00C4BB1E  palignr      site 0x00568159 -> 0x0056815F
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm4
movdqu [rsp+16], xmm0
movdqa xmm0, xmm2
psrldq xmm0, 4
pslldq xmm4, 12
por    xmm4, xmm0
movdqu [rsp+32], xmm4
movdqu xmm0, [rsp+16]
movdqu xmm4, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 27] frag 1  0x00C4BB20..0x00C4BB5E  palignr      site 0x00568192 -> 0x00568198
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm3
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 28] frag 1  0x00C4BB60..0x00C4BB9E  palignr      site 0x005681C7 -> 0x005681CD
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm6
movdqu [rsp+16], xmm0
movdqa xmm0, xmm4
psrldq xmm0, 4
pslldq xmm6, 12
por    xmm6, xmm0
movdqu [rsp+32], xmm6
movdqu xmm0, [rsp+16]
movdqu xmm6, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 29] frag 1  0x00C4BBA0..0x00C4BBDE  palignr      site 0x005681F4 -> 0x005681FA
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm7
movdqu [rsp+16], xmm0
movdqa xmm0, xmm5
psrldq xmm0, 4
pslldq xmm7, 12
por    xmm7, xmm0
movdqu [rsp+32], xmm7
movdqu xmm0, [rsp+16]
movdqu xmm7, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 30] frag 1  0x00C4BBE0..0x00C4BC1E  palignr      site 0x00568221 -> 0x00568227
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqa xmm0, xmm6
psrldq xmm0, 4
pslldq xmm3, 12
por    xmm3, xmm0
movdqu [rsp+32], xmm3
movdqu xmm0, [rsp+16]
movdqu xmm3, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 31] frag 1  0x00C4BC20..0x00C4BC5E  palignr      site 0x0056825A -> 0x00568260
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqa xmm0, xmm7
psrldq xmm0, 4
pslldq xmm2, 12
por    xmm2, xmm0
movdqu [rsp+32], xmm2
movdqu xmm0, [rsp+16]
movdqu xmm2, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 32] frag 1  0x00C4BC60..0x00C4BC9E  palignr      site 0x0056828B -> 0x00568291
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm1
movdqu [rsp+16], xmm0
movdqa xmm0, xmm3
psrldq xmm0, 4
pslldq xmm1, 12
por    xmm1, xmm0
movdqu [rsp+32], xmm1
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 33] frag 1  0x00C4BCA0..0x00C4BCE3  palignr      site 0x005682B0 -> 0x005682B6
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm0
movdqu [rsp+16], xmm14
movdqa xmm14, xmm2
psrldq xmm14, 4
pslldq xmm0, 12
por    xmm0, xmm14
movdqu [rsp+32], xmm0
movdqu xmm14, [rsp+16]
movdqu xmm0, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 34] frag 1  0x00C4BCF0..0x00C4BD2E  palignr      site 0x0056D859 -> 0x0056D85F
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm0
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 35] frag 1  0x00C4BD30..0x00C4BD6E  palignr      site 0x0056D8D7 -> 0x0056D8DD
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm7
movdqu [rsp+16], xmm0
movdqa xmm0, xmm2
psrldq xmm0, 4
pslldq xmm7, 12
por    xmm7, xmm0
movdqu [rsp+32], xmm7
movdqu xmm0, [rsp+16]
movdqu xmm7, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 36] frag 1  0x00C4BD70..0x00C4BDAE  palignr      site 0x0056DA9E -> 0x0056DAA4
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm1
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 37] frag 1  0x00C4BDB0..0x00C4BDEE  palignr      site 0x0056DB1C -> 0x0056DB22
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm7
movdqu [rsp+16], xmm0
movdqa xmm0, xmm3
psrldq xmm0, 4
pslldq xmm7, 12
por    xmm7, xmm0
movdqu [rsp+32], xmm7
movdqu xmm0, [rsp+16]
movdqu xmm7, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 38] frag 1  0x00C4BDF0..0x00C4BE2E  palignr      site 0x0056DCE7 -> 0x0056DCED
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm2
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 39] frag 1  0x00C4BE30..0x00C4BE6E  palignr      site 0x0056DD65 -> 0x0056DD6B
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm7
movdqu [rsp+16], xmm0
movdqa xmm0, xmm0
psrldq xmm0, 4
pslldq xmm7, 12
por    xmm7, xmm0
movdqu [rsp+32], xmm7
movdqu xmm0, [rsp+16]
movdqu xmm7, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 40] frag 1  0x00C4BE70..0x00C4BEAE  palignr      site 0x0056DF2E -> 0x0056DF34
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm5
movdqu [rsp+16], xmm0
movdqa xmm0, xmm3
psrldq xmm0, 4
pslldq xmm5, 12
por    xmm5, xmm0
movdqu [rsp+32], xmm5
movdqu xmm0, [rsp+16]
movdqu xmm5, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 41] frag 2  0x00C4C0C0..0x00C4C0FE  palignr      site 0x0056DFAC -> 0x0056DFB2
# ========================================================================
pushfq
sub  rsp, 88
movdqu [rsp], xmm7
movdqu [rsp+16], xmm0
movdqa xmm0, xmm1
psrldq xmm0, 4
pslldq xmm7, 12
por    xmm7, xmm0
movdqu [rsp+32], xmm7
movdqu xmm0, [rsp+16]
movdqu xmm7, [rsp+32]
add  rsp, 88
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 42] frag 2  0x00C4C100..0x00C4C1DC  pmaddubsw    site 0x0065576A -> 0x00655773
# ========================================================================
pushfq
push rax
push rcx
push rdx
push rsi
push rdi
push r8
sub  rsp, 248
mov qword ptr [rsp+176], rsi
mov qword ptr [rsp+184], rdi
mov qword ptr [rsp+192], r8
movdqu [rsp], xmm2
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
lea  r8, [rip -12597775]
movdqu xmm0, xmm2
movdqu xmm1, xmmword ptr [r8]
movdqu [rsp+64], xmm0
movdqu [rsp+80], xmm1
xor  eax, eax
.L42_pm_top:
mov  edx, eax
shl  edx, 1
movzx ecx, byte ptr [rsp+64+rdx]
movsx esi, byte ptr [rsp+80+rdx]
imul ecx, esi
movzx edi, byte ptr [rsp+64+rdx+1]
movsx esi, byte ptr [rsp+80+rdx+1]
imul edi, esi
add  ecx, edi
cmp  ecx, 32767
mov  esi, 32767
cmovg ecx, esi
cmp  ecx, -32768
mov  esi, -32768
cmovl ecx, esi
mov  word ptr [rsp+96+rax*2], cx
inc  eax
cmp  eax, 8
jb   .L42_pm_top
movdqu xmm2, [rsp+96]
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+32]
mov  rsi, qword ptr [rsp+176]
mov  rdi, qword ptr [rsp+184]
mov  r8, qword ptr [rsp+192]
add  rsp, 248
pop  r8
pop  rdi
pop  rsi
pop  rdx
pop  rcx
pop  rax
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 43] frag 2  0x00C4C1E0..0x00C4C2BC  pmaddubsw    site 0x00655777 -> 0x00655780
# ========================================================================
pushfq
push rax
push rcx
push rdx
push rsi
push rdi
push r8
sub  rsp, 248
mov qword ptr [rsp+176], rsi
mov qword ptr [rsp+184], rdi
mov qword ptr [rsp+192], r8
movdqu [rsp], xmm3
movdqu [rsp+16], xmm0
movdqu [rsp+32], xmm1
lea  r8, [rip -12598063]
movdqu xmm0, xmm3
movdqu xmm1, xmmword ptr [r8]
movdqu [rsp+64], xmm0
movdqu [rsp+80], xmm1
xor  eax, eax
.L43_pm_top:
mov  edx, eax
shl  edx, 1
movzx ecx, byte ptr [rsp+64+rdx]
movsx esi, byte ptr [rsp+80+rdx]
imul ecx, esi
movzx edi, byte ptr [rsp+64+rdx+1]
movsx esi, byte ptr [rsp+80+rdx+1]
imul edi, esi
add  ecx, edi
cmp  ecx, 32767
mov  esi, 32767
cmovg ecx, esi
cmp  ecx, -32768
mov  esi, -32768
cmovl ecx, esi
mov  word ptr [rsp+96+rax*2], cx
inc  eax
cmp  eax, 8
jb   .L43_pm_top
movdqu xmm3, [rsp+96]
movdqu xmm0, [rsp+16]
movdqu xmm1, [rsp+32]
mov  rsi, qword ptr [rsp+176]
mov  rdi, qword ptr [rsp+184]
mov  r8, qword ptr [rsp+192]
add  rsp, 248
pop  r8
pop  rdi
pop  rsi
pop  rdx
pop  rcx
pop  rax
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 44] frag 2  0x00C4C2C0..0x00C4C2FB  ptest        site 0x006072BF -> 0x006072C4
# ========================================================================
pushfq
push rax
push rcx
sub  rsp, 0x18
movdqu [rsp], xmm1
mov  rax, qword ptr [rsp]
or   rax, qword ptr [rsp+0x08]
setz cl
movzx ecx, cl
shl  ecx, 6
or   ecx, 1
and  qword ptr [rsp+0x28], -0x8D6
or   qword ptr [rsp+0x28], rcx
add  rsp, 0x18
pop  rcx
pop  rax
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 45] frag 2  0x00C4C300..0x00C4C33B  ptest        site 0x00607338 -> 0x0060733D
# ========================================================================
pushfq
push rax
push rcx
sub  rsp, 0x18
movdqu [rsp], xmm1
mov  rax, qword ptr [rsp]
or   rax, qword ptr [rsp+0x08]
setz cl
movzx ecx, cl
shl  ecx, 6
or   ecx, 1
and  qword ptr [rsp+0x28], -0x8D6
or   qword ptr [rsp+0x28], rcx
add  rsp, 0x18
pop  rcx
pop  rax
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 46] frag 2  0x00C4C340..0x00C4C37B  ptest        site 0x006073C7 -> 0x006073CC
# ========================================================================
pushfq
push rax
push rcx
sub  rsp, 0x18
movdqu [rsp], xmm1
mov  rax, qword ptr [rsp]
or   rax, qword ptr [rsp+0x08]
setz cl
movzx ecx, cl
shl  ecx, 6
or   ecx, 1
and  qword ptr [rsp+0x28], -0x8D6
or   qword ptr [rsp+0x28], rcx
add  rsp, 0x18
pop  rcx
pop  rax
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 47] frag 2  0x00C4C380..0x00C4C39D  pinsrb       site 0x0054A676 -> 0x0054A67C
# ========================================================================
lea  rsp, [rsp-16]
movdqu [rsp], xmm0
mov  byte ptr [rsp+15], al
movdqu xmm0, [rsp]
lea  rsp, [rsp+16]
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 48] frag 2  0x00C4C3A0..0x00C4C3B8  pextrd       site 0x0042B9DA -> 0x0042B9E0
# ========================================================================
lea  rsp, [rsp-16]
movdqu [rsp], xmm1
mov  eax, dword ptr [rsp+4]
lea  rsp, [rsp+16]
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 49] frag 2  0x00C4C3C0..0x00C4C427  pblendvb     site 0x0060EA09 -> 0x0060EA0F
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm11
movdqa xmm1, xmm1
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm11, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 50] frag 2  0x00C4C430..0x00C4C495  pblendvb     site 0x0060EA3E -> 0x0060EA43
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm2
movdqa xmm1, xmm1
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm2, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 51] frag 2  0x00C4C4A0..0x00C4C505  pblendvb     site 0x0060EA50 -> 0x0060EA55
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm6
movdqa xmm1, xmm2
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm6, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 52] frag 2  0x00C4C510..0x00C4C578  pblendvb     site 0x0060EA77 -> 0x0060EA7D
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm10
movdqa xmm1, xmm9
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm10, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 53] frag 2  0x00C4C580..0x00C4C5E5  pblendvb     site 0x0060EA8E -> 0x0060EA93
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm3
movdqa xmm1, xmm5
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm3, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344

# ========================================================================
# [ 54] frag 2  0x00C4C5F0..0x00C4C656  pblendvb     site 0x0060EA97 -> 0x0060EA9D
# ========================================================================
pushfq
sub  rsp, 0x58
movdqu [rsp], xmm1
movdqu [rsp+0x10], xmm2
movdqu [rsp+0x20], xmm3
movdqu [rsp+0x30], xmm3
movdqa xmm1, xmm10
movdqu xmm2, xmm0
pxor xmm3, xmm3
pcmpgtb xmm3, xmm2
pand xmm1, xmm3
movdqu xmm2, [rsp+0x30]
pandn xmm3, xmm2
por  xmm1, xmm3
movdqu [rsp+0x40], xmm1
movdqu xmm1, [rsp]
movdqu xmm2, [rsp+0x10]
movdqu xmm3, [rsp+0x20]
movdqu xmm3, [rsp+0x40]
add  rsp, 0x58
popfq
.byte 0xe9
.long 0x11223344
__popf_end:
