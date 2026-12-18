; Branches out of the patch use bra.a/bsr.a (24-bit displacement), with the condition inverted:
; RX gas resolves a conditional branch to an absolute address (a number or an .equ) as if the
; code were at address 0, without a relocation, and rx-elf-ld writes a displacement of 0 when a
; conditional branch to a symbol is out of its range (8 bits, 16 for beq/bne), without an error.
mov.l 0xd0[r6], r1
bsr.a 0x13e0
mov.l 0xd0[r6], r1
bsr.a 0x14d0
mov.l 0xd0[r6], r3
movu.b [r3], r3
cmp #0, r3
bne 1f
bra.a 0xb20
1:
