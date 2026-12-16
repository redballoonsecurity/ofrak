"""
Test the Renesas RX segment injection (`SegmentInjectorModifierRX`).
"""
import random

import pytest

from ofrak import OFRAKContext
from ofrak.core.architecture import ProgramAttributes
from ofrak.core.code_region import CodeRegion
from ofrak.core.patch_maker.rx_modifiers import SegmentInjectorModifierRX, rx_stored_pieces
from ofrak.core.patch_maker.modifiers import SegmentInjectorModifierConfig
from ofrak.core.program import Program
from ofrak_patch_maker.toolchain.model import Segment
from ofrak_type import (
    BitWidth,
    Endianness,
    InstructionSet,
    MemoryPermissions,
    Range,
    SubInstructionSet,
)

VADDR = 0x1000
SIZE = 0x20
# Stored-layout firmware bytes: distinct, so a byte written to the wrong address shows
FIRMWARE = bytes(range(0x80, 0x80 + SIZE))


def _segment(vm_address: int, length: int, perms: MemoryPermissions) -> Segment:
    return Segment(
        segment_name=".text" if perms & MemoryPermissions.X else ".data",
        vm_address=vm_address,
        offset=0,
        is_entry=False,
        length=length,
        access_perms=perms,
    )


def _stored(address: int, code: bytes) -> bytes:
    """FIRMWARE with the instruction bytes `code` at `address`, byte by byte (A stored at A ^ 3)."""
    image = bytearray(FIRMWARE)
    for i, byte in enumerate(code):
        image[((address + i) ^ 3) - VADDR] = byte
    return bytes(image)


async def _program(ofrak_context: OFRAKContext, endianness: Endianness):
    program = await ofrak_context.create_root_resource("rx_program", FIRMWARE, tags=(Program,))
    program.add_attributes(
        ProgramAttributes(
            InstructionSet.RX, SubInstructionSet.RXv3, BitWidth.BIT_32, endianness, None
        )
    )
    await program.save()
    await program.create_child_from_view(CodeRegion(VADDR, SIZE), data_range=Range(0, SIZE))
    return program


def test_rx_stored_pieces():
    """
    A trampoline (bra.a, nop) at an aligned address: one whole word, then the last instruction
    byte at the end of the next word.
    """
    assert rx_stored_pieces(0xFFC08350, bytes.fromhex("0438df0203")) == [
        (0xFFC08350, bytes.fromhex("02df3804")),
        (0xFFC08357, bytes.fromhex("03")),
    ]
    assert rx_stored_pieces(0x1001, b"\x01\x02") == [(0x1001, b"\x02\x01")]
    assert rx_stored_pieces(0x1000, b"\x01\x02\x03\x04" * 2) == [(0x1000, b"\x04\x03\x02\x01" * 2)]


async def test_segment_injector_rx_module_example(ofrak_context: OFRAKContext):
    """
    The example of the rx_modifiers module docstring: the middle one of three instructions,
    straddling two words, replaced with add #0x10, r1, r1.
    """
    stored = bytes.fromhex("75e8007112ef1243")
    program = await ofrak_context.create_root_resource("rx_program", stored, tags=(Program,))
    program.add_attributes(
        ProgramAttributes(
            InstructionSet.RX, SubInstructionSet.RXv3, BitWidth.BIT_32, Endianness.BIG_ENDIAN, None
        )
    )
    await program.save()
    await program.create_child_from_view(CodeRegion(0x1000, 8), data_range=Range(0, 8))
    patch = bytes.fromhex("711110")
    assert rx_stored_pieces(0x1003, patch) == [(0x1000, b"\x71"), (0x1006, b"\x10\x11")]
    config = SegmentInjectorModifierConfig(
        ((_segment(0x1003, len(patch), MemoryPermissions.RX), patch),)
    )
    await program.run(SegmentInjectorModifierRX, config)
    assert await program.get_data() == bytes.fromhex("71e8007112ef1011")


def test_rx_stored_pieces_any_address_and_length():
    """
    Every instruction byte A is stored at A ^ 3, nothing else is written, in at most 3 pieces.
    """
    rng = random.Random(0)
    for _ in range(2000):
        address = rng.randrange(0x1000, 0x1010)
        code = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 20)))
        pieces = rx_stored_pieces(address, code)
        stored = {}
        for piece_address, piece in pieces:
            for i, byte in enumerate(piece):
                assert piece_address + i not in stored
                stored[piece_address + i] = byte
        assert stored == {(address + i) ^ 3: byte for i, byte in enumerate(code)}
        assert len(pieces) <= 3


@pytest.mark.parametrize(
    "address, code",
    [
        (0x1008, bytes.fromhex("0438df0203")),  # aligned start, partial last word
        (0x1003, bytes.fromhex("0438df0203")),  # partial first and last words
        (0x1005, b"\x03"),  # one byte inside a word
        (0x1004, bytes(range(1, 13))),  # whole words
    ],
)
async def test_segment_injector_rx_big_endian_code(ofrak_context: OFRAKContext, address, code):
    """
    Big-endian data: code is written in the stored layout, the firmware bytes in the words it
    shares with the patch are kept.
    """
    program = await _program(ofrak_context, Endianness.BIG_ENDIAN)
    config = SegmentInjectorModifierConfig(
        ((_segment(address, len(code), MemoryPermissions.RX), code),)
    )
    await program.run(SegmentInjectorModifierRX, config)
    assert await program.get_data() == _stored(address, code)


async def test_segment_injector_rx_big_endian_data(ofrak_context: OFRAKContext):
    """
    Big-endian data: data segments are written as is, next to code that does not share their
    words.
    """
    program = await _program(ofrak_context, Endianness.BIG_ENDIAN)
    code, data = bytes.fromhex("0438df0203"), b"\x11\x22\x33"
    config = SegmentInjectorModifierConfig(
        (
            (_segment(0x1000, len(code), MemoryPermissions.RX), code),
            (_segment(0x1009, len(data), MemoryPermissions.RW), data),
        )
    )
    await program.run(SegmentInjectorModifierRX, config)
    expected = bytearray(_stored(0x1000, code))
    expected[9:12] = data
    assert await program.get_data() == bytes(expected)


async def test_segment_injector_rx_code_and_data_share_a_word(ofrak_context: OFRAKContext):
    """
    Big-endian data: a code segment and a data segment in the same 32-bit word is an error.
    """
    program = await _program(ofrak_context, Endianness.BIG_ENDIAN)
    config = SegmentInjectorModifierConfig(
        (
            (_segment(0x1000, 5, MemoryPermissions.RX), bytes(5)),
            (_segment(0x1006, 2, MemoryPermissions.R), bytes(2)),
        )
    )
    with pytest.raises(ValueError, match="share 32-bit words"):
        await program.run(SegmentInjectorModifierRX, config)


async def test_segment_injector_rx_little_endian(ofrak_context: OFRAKContext):
    """
    Little-endian data: code is stored in instruction order, segments are injected unchanged.
    """
    program = await _program(ofrak_context, Endianness.LITTLE_ENDIAN)
    code = bytes.fromhex("0438df0203")
    config = SegmentInjectorModifierConfig(
        ((_segment(0x1003, len(code), MemoryPermissions.RX), code),)
    )
    await program.run(SegmentInjectorModifierRX, config)
    expected = bytearray(FIRMWARE)
    expected[3:8] = code
    assert await program.get_data() == bytes(expected)
