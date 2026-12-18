; Branches out of the patch use bra.a/bsr.a (24-bit displacement), with the condition inverted:
; RX gas resolves a conditional branch to an absolute address (a number or an .equ) as if the
; code were at address 0, without a relocation, and rx-elf-ld writes a displacement of 0 when a
; conditional branch to a symbol is out of its range (8 bits, 16 for beq/bne), without an error.
bsr.a 0x734
mov.l 4[r6], r3
mov.l r1, 12[r3]
movu.b 1[r3], r2
cmp #0, r2
sceq.l r2
mov.b r2, 2[r3]
mov.b r2, 1[r3]
movu.b 7[r3], r2
add #1, r2
mov.b r2, 7[r3]
cmp #4, r2
bgtu 1f
bra.a reloc_0x13ce_0x13d6
1:
