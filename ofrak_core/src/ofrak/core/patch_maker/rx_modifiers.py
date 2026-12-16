"""
Patch injection for Renesas RX with big-endian data (MDE = big endian).

RX instructions are little endian whatever the data endianness, so with big-endian data each
32-bit instruction word is stored byte-reversed in memory: the instruction byte at address A is
stored at address A ^ 3, data is stored as is. Firmware images (flash, .mot, ELF executables
linked with elf32-rx-be) hold that stored layout. The PatchMaker links big-endian executables with
elf32-rx-be-ns, so their code segments hold the instruction stream at each address
(`GNURX_14_Toolchain`): `SegmentInjectorModifierRX` writes them into the stored layout.

Example: three instructions at 0x1000, and a patch replacing the middle one, which straddles the
two words, with `add #0x10, r1, r1` (71 11 10)::

    address               0x1000       0x1004
    instruction order     71 00 e8 75  43 12 ef 12   add #-24, r0, r0  (71 00 e8) at 0x1000
                                                     mov.l #0x12, r3   (75 43 12) at 0x1003
                                                     mov.l r1, r2      (ef 12)    at 0x1006
    stored layout         75 e8 00 71  12 ef 12 43   each word reversed

The patch's code segment is 71 11 10 (add #0x10, r1, r1) at 0x1003, in instruction order. Its
bytes go to 0x1003 ^ 3, 0x1004 ^ 3 and 0x1005 ^ 3, i.e. two pieces, (0x1000, 71) and
(0x1006, 10 11) (`rx_stored_pieces`), which leave the bytes of the other two instructions as they
are::

    instruction order     71 00 e8 71  11 10 ef 12   add #-24, r0, r0  (71 00 e8) at 0x1000
                                                     add #0x10, r1, r1 (71 11 10) at 0x1003
                                                     mov.l r1, r2      (ef 12)    at 0x1006
    stored layout         71 e8 00 71  12 ef 10 11   each word reversed
"""
import logging
from dataclasses import replace
from typing import List, Tuple

from ofrak.core.architecture import ProgramAttributes
from ofrak.core.patch_maker.modifiers import (
    SegmentInjectorModifier,
    SegmentInjectorModifierConfig,
)
from ofrak.resource import Resource
from ofrak_patch_maker.toolchain.model import Segment
from ofrak_type import Endianness, InstructionSet, MemoryPermissions, Range

LOGGER = logging.getLogger(__name__)

RX_WORD_SIZE = 4


def rx_stored_pieces(address: int, code: bytes) -> List[Tuple[int, bytes]]:
    """
    Convert instruction bytes to the big-endian RX stored layout.

    The instruction byte at `address + i` is stored at `(address + i) ^ 3`. The result holds only
    the bytes of `code`, as contiguous `(stored address, stored bytes)` pieces in address order: a
    partial first word, the whole words, a partial last word (at most 3 pieces). The bytes of the
    words they share with `code` are left as they are.

    :param address: address of the first instruction byte
    :param code: instruction bytes, in instruction order

    :return: the stored pieces
    """
    pieces: List[Tuple[int, bytes]] = []
    end = address + len(code)
    word = address & ~(RX_WORD_SIZE - 1)
    while word < end:
        start_in_word = max(address, word) - word
        end_in_word = min(end, word + RX_WORD_SIZE) - word
        stored_address = word + RX_WORD_SIZE - end_in_word
        stored = code[word + start_in_word - address : word + end_in_word - address][::-1]
        if pieces and pieces[-1][0] + len(pieces[-1][1]) == stored_address:
            previous_address, previous = pieces.pop()
            pieces.append((previous_address, previous + stored))
        else:
            pieces.append((stored_address, stored))
        word += RX_WORD_SIZE
    return pieces


def _rx_word_range(segment: Segment) -> Range:
    """The aligned 32-bit words a segment covers."""
    start = segment.vm_address & ~(RX_WORD_SIZE - 1)
    end = (segment.vm_address + segment.length + RX_WORD_SIZE - 1) & ~(RX_WORD_SIZE - 1)
    return Range(start, end)


def _is_code(segment: Segment) -> bool:
    return bool(segment.access_perms.value & MemoryPermissions.X.value)


def _is_written(segment: Segment) -> bool:
    return segment.length > 0 and segment.is_allocated and not segment.is_bss


class SegmentInjectorModifierRX(SegmentInjectorModifier):
    """
    Injects PatchMaker segments into a Renesas RX program, like `SegmentInjectorModifier`. With
    big-endian data, code segments are written in the stored layout, where each 32-bit instruction
    word is byte-reversed: the bytes of the patch only, so a patch of any size at any address keeps
    the instructions around it. Data segments, and programs with little-endian data, are injected
    unchanged. A code segment and a data segment cannot share a 32-bit word in that layout, which
    is an error.
    """

    async def modify(self, resource: Resource, config: SegmentInjectorModifierConfig) -> None:
        program_attributes = await resource.analyze(ProgramAttributes)
        if (
            program_attributes.isa is not InstructionSet.RX
            or program_attributes.endianness is not Endianness.BIG_ENDIAN
        ):
            await super().modify(resource, config)
            return

        written = [segment for segment, _ in config.segments_and_data if _is_written(segment)]
        for code_segment in filter(_is_code, written):
            for data_segment in (segment for segment in written if not _is_code(segment)):
                code_words = _rx_word_range(code_segment)
                data_words = _rx_word_range(data_segment)
                if code_words.overlaps(data_words):
                    raise ValueError(
                        f"Code segment {code_segment.segment_name} and data segment "
                        f"{data_segment.segment_name} share 32-bit words "
                        f"({code_words.intersect(data_words)}), which big-endian RX memory cannot "
                        f"hold"
                    )

        stored_segments: List[Tuple[Segment, bytes]] = []
        for segment, data in config.segments_and_data:
            if not (_is_written(segment) and _is_code(segment)):
                stored_segments.append((segment, data))
                continue
            for stored_address, stored in rx_stored_pieces(segment.vm_address, data):
                stored_segments.append(
                    (replace(segment, vm_address=stored_address, length=len(stored)), stored)
                )
        await super().modify(resource, SegmentInjectorModifierConfig(tuple(stored_segments)))
