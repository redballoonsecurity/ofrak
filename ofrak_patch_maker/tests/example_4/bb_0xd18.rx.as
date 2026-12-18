; Branches out of the patch use bra.a/bsr.a (24-bit displacement), with the condition inverted:
; RX gas resolves a conditional branch to an absolute address (a number or an .equ) as if the
; code were at address 0, without a relocation, and rx-elf-ld writes a displacement of 0 when a
; conditional branch to a symbol is out of its range (8 bits, 16 for beq/bne), without an error.
movu.w 12[r6], r3
cmp #0, r3
bgt 1f
bra.a 0xd38
1:
