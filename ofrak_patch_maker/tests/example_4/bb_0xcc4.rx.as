; Branches out of the patch use bra.a/bsr.a (24-bit displacement), with the condition inverted:
; RX gas resolves a conditional branch to an absolute address (a number or an .equ) as if the
; code were at address 0, without a relocation, and rx-elf-ld writes a displacement of 0 when a
; conditional branch to a symbol is out of its range (8 bits, 16 for beq/bne), without an error.
push.l r6
add #-0x14, r0
mov.l r0, r6
mov.l r1, 4[r6]
mov.l r2, [r6]
mov.l [r6], r3
movu.b 5[r3], r3
mov.b r3, 15[r6]
mov.l 4[r6], r3
movu.b 3[r3], r3
shll #8, r3
mov.l 4[r6], r2
movu.b 2[r2], r2
add r2, r3
mov.w r3, 12[r6]
mov.l 4[r6], r3
movu.b 4[r3], r3
shar #2, r3
and #3, r3
mov.b r3, 11[r6]
movu.b 11[r6], r3
cmp #0, r3
scne.l r3
mov.l [r6], r2
mov.b r3, 5[r2]
mov.l [r6], r3
movu.b 5[r3], r3
cmp #0, r3
bne 1f
bra.a 0xd2c
1:
