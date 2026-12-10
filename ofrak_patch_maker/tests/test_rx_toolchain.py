"""
Test the GNURX (GCC for Renesas RX) toolchain functionality.
"""
import os
import tempfile
from typing import Tuple

import pytest

from ofrak_patch_maker.model import FEM, PatchRegionConfig
from ofrak_patch_maker.patch_maker import PatchMaker
from ofrak_patch_maker.toolchain.gnu_rx import GNURX_14_Toolchain
from ofrak_patch_maker.toolchain.model import (
    BinFileType,
    CompilerOptimizationLevel,
    Segment,
    ToolchainConfig,
)
from ofrak_type import ArchInfo, InstructionSet, BitWidth, Endianness
from ofrak_type.architecture import SubInstructionSet

from .toolchain_under_test import CURRENT_DIRECTORY, ToolchainUnderTest
from .toolchain_asm import run_challenge_3_reloc_toy_example_test, run_monkey_patch_test
from .toolchain_c import run_bounds_check_test, run_hello_world_test

RX_EXTENSION = ".rx"


@pytest.fixture(
    params=[
        ToolchainUnderTest(
            GNURX_14_Toolchain,
            ArchInfo(
                InstructionSet.RX,
                sub_isa,
                BitWidth.BIT_32,
                endianness,
                None,
            ),
            RX_EXTENSION,
        )
        for sub_isa, endianness in (
            (SubInstructionSet.RXv1, Endianness.LITTLE_ENDIAN),
            (SubInstructionSet.RXv3, Endianness.LITTLE_ENDIAN),
            # Big-endian data (MDE = big endian), code still little endian
            (SubInstructionSet.RXv2, Endianness.BIG_ENDIAN),
            (SubInstructionSet.RXv3, Endianness.BIG_ENDIAN),
        )
    ]
)
def toolchain_under_test(request) -> ToolchainUnderTest:
    return request.param


# ASM Tests
def test_challenge_3_reloc_toy_example(toolchain_under_test: ToolchainUnderTest):
    run_challenge_3_reloc_toy_example_test(toolchain_under_test)


def test_monkey_patch(toolchain_under_test: ToolchainUnderTest):
    """
    rx-elf-ld has no -pie, so the (relocatable) monkey patch pattern is rejected.
    """
    with pytest.raises(ValueError) as e_info:
        run_monkey_patch_test(toolchain_under_test)
    assert str(e_info.value) == "-pie is not supported by rx-elf-ld"


def test_bounds_check(toolchain_under_test: ToolchainUnderTest):
    run_bounds_check_test(toolchain_under_test)


def test_hello_world(toolchain_under_test: ToolchainUnderTest):
    run_hello_world_test(toolchain_under_test)


def _make_toolchain(proc: ArchInfo, **config_overrides) -> GNURX_14_Toolchain:
    config = ToolchainConfig(
        file_format=BinFileType.ELF,
        force_inlines=False,
        relocatable=False,
        no_std_lib=True,
        no_jump_tables=True,
        no_bss_section=False,
        compiler_optimization_level=CompilerOptimizationLevel.FULL,
        **config_overrides,
    )
    return GNURX_14_Toolchain(proc, config)


def _rx_proc(sub_isa=SubInstructionSet.RXv3, endianness=Endianness.LITTLE_ENDIAN) -> ArchInfo:
    return ArchInfo(InstructionSet.RX, sub_isa, BitWidth.BIT_32, endianness, None)


def _segments_and_data(fem: FEM) -> Tuple[Tuple[Segment, bytes], ...]:
    """
    The non-empty segments of the linked executable and their contents in the file, as OFRAK
    injects them (SegmentInjectorModifierConfig.from_fem).
    """
    with open(fem.executable.path, "rb") as f:
        exe_data = f.read()
    return tuple(
        (
            segment,
            b"\0" * segment.length
            if segment.is_bss
            else exe_data[segment.offset : segment.offset + segment.length],
        )
        for segment in fem.executable.segments
        if segment.length > 0
    )


def test_isa_flag(toolchain_under_test: ToolchainUnderTest):
    toolchain = _make_toolchain(toolchain_under_test.proc)
    isa = toolchain_under_test.proc.sub_isa.value[-2:]
    assert f"-misa={isa}" in toolchain._compiler_flags
    assert f"-misa={isa}" in toolchain._assembler_flags


def test_renesas_sections_merged(toolchain_under_test: ToolchainUnderTest, tmp_path):
    """
    GNURX emits code in "P" (plus C/D/B data sections). hello_world.c also has a function in an
    explicit ".text" section; both must end up in a single ".text".
    """
    toolchain = _make_toolchain(toolchain_under_test.proc)
    source = os.path.join(CURRENT_DIRECTORY, "example_1", "hello_world.c")
    obj = toolchain.compile(source, [], str(tmp_path))
    names = [s.segment_name for s in toolchain.get_bin_file_segments(obj)]
    assert names.count(".text") == 1
    assert not {"P", "C", "D", "D_1", "D_2", "B", "B_1", "B_2"} & set(names)


@pytest.mark.parametrize(
    "config_overrides",
    [{}, {"compiler_target": "v3", "assembler_target": "v3"}],
    ids=["no targets", "with targets"],
)
def test_rejects_other_isa(config_overrides):
    """A non-RX processor is rejected, also when the targets are given in the config."""
    with pytest.raises(ValueError) as e_info:
        _make_toolchain(
            ArchInfo(InstructionSet.ARM, None, BitWidth.BIT_32, Endianness.LITTLE_ENDIAN, None),
            **config_overrides,
        )
    assert str(e_info.value) == (
        "The GNURX toolchain does not support ISAs which are not RX; given ISA ARM"
    )


def test_no_sub_isa(tmp_path):
    """Without a sub-ISA no -misa is passed, and GNURX uses its default ISA."""
    toolchain = _make_toolchain(_rx_proc(sub_isa=None))
    assert not any(flag.startswith("-misa") for flag in toolchain._compiler_flags)
    assert not any(flag.startswith("-misa") for flag in toolchain._assembler_flags)
    source = os.path.join(CURRENT_DIRECTORY, "example_1", "hello_world.c")
    obj = toolchain.compile(source, [], str(tmp_path))
    assert ".text" in [s.segment_name for s in toolchain.get_bin_file_segments(obj)]


def test_target_overrides(tmp_path):
    """
    compiler_target/assembler_target replace the ISA version from the sub-ISA, and
    compiler_cpu/assembler_cpu are passed as -mcpu.
    """
    toolchain = _make_toolchain(
        _rx_proc(sub_isa=SubInstructionSet.RXv2),
        compiler_target="v3",
        assembler_target="v3",
        compiler_cpu="rx72t",
        assembler_cpu="rx72t",
    )
    for flags in (
        toolchain._compiler_flags,
        toolchain._preprocessor_flags,
        toolchain._assembler_flags,
    ):
        assert "-misa=v3" in flags
        assert "-misa=v2" not in flags
        assert "-mcpu=rx72t" in flags
    toolchain.compile(
        os.path.join(CURRENT_DIRECTORY, "example_1", "hello_world.c"), [], str(tmp_path)
    )
    toolchain.assemble(
        os.path.join(CURRENT_DIRECTORY, "example_2", "bom.rx.S"), [], str(tmp_path)
    )


@pytest.mark.parametrize("hard_float", [False, True])
def test_float_flags(hard_float: bool):
    """
    Without hard_float, -nofpu goes to the compiler and to the preprocessor (it removes
    __RX_FPU_INSNS__, which .S files may test).
    """
    toolchain = _make_toolchain(_rx_proc(), hard_float=hard_float)
    assert ("-nofpu" in toolchain._compiler_flags) is not hard_float
    assert ("-nofpu" in toolchain._preprocessor_flags) is not hard_float


@pytest.mark.parametrize("hard_float", [False, True])
def test_float_preprocessor_macro(hard_float: bool, tmp_path):
    """A .S file sees __RX_FPU_INSNS__ only with hard_float."""
    asm_path = os.path.join(tmp_path, "fpu.rx.S")
    with open(asm_path, "w") as f:
        f.write(
            "#ifdef __RX_FPU_INSNS__\n"
            "    .global _fpu_on\n"
            "_fpu_on:\n"
            "#else\n"
            "    .global _fpu_off\n"
            "_fpu_off:\n"
            "#endif\n"
            "    rts\n"
        )
    toolchain = _make_toolchain(_rx_proc(), hard_float=hard_float)
    preprocessed = toolchain.preprocess(asm_path, [], out_dir=str(tmp_path))
    obj = toolchain.assemble(preprocessed, [], str(tmp_path))
    symbols = toolchain.get_bin_file_symbols(obj)
    assert ("_fpu_on" in symbols) is hard_float
    assert ("_fpu_off" in symbols) is not hard_float


def test_assemble(toolchain_under_test: ToolchainUnderTest, tmp_path):
    """
    example_2/bom.rx.S (five "add r1, r1, r2") assembles into a ".text" section with the
    instructions in order, for either data endianness, and defines _main1.
    """
    toolchain = _make_toolchain(toolchain_under_test.proc)
    source = os.path.join(CURRENT_DIRECTORY, "example_2", "bom.rx.S")
    obj = toolchain.assemble(source, [], str(tmp_path))
    segments = {s.segment_name: s for s in toolchain.get_bin_file_segments(obj)}
    assert not {"P", "C", "D", "D_1", "D_2", "B", "B_1", "B_2"} & set(segments)
    text = segments[".text"]
    with open(obj, "rb") as f:
        f.seek(text.offset)
        code = f.read(text.length)
    # add r1, r1, r2 (3-operand form)
    assert code == bytes.fromhex("ff2211") * 5
    assert "_main1" in toolchain.get_bin_file_symbols(obj)


# Code and data with known contents: the instruction bytes are the same for either data
# endianness, the data word is stored in the data endianness.
BYTE_ORDER_ASM = """
    .section .text
    .global _byte_order_code
_byte_order_code:
    mov.l #0x12345678, r1
    add #0x55, r1
    rts
    nop
    .section .rodata
    .global _byte_order_data
_byte_order_data:
    .long 0x11223344
    .long _byte_order_code
"""
# mov.l #0x12345678, r1; add #0x55, r1 (assembled as add #imm8, r1, r1); rts; nop
CODE_BYTES = bytes.fromhex("fb1278563412" "711155" "02" "03")


def test_executable_byte_order(toolchain_under_test: ToolchainUnderTest):
    """
    The segment contents OFRAK injects (read from the linked executable at each segment's file
    offset) are code in instruction order and data in the data endianness.

    binutils stores the code of big-endian RX executables byte-swapped in 32-bit words (the memory
    image layout) unless linked with the non-swapping elf32-rx-be-ns target.
    """
    build_dir = tempfile.mkdtemp()
    asm_path = os.path.join(build_dir, "byte_order.rx.S")
    with open(asm_path, "w") as f:
        f.write(BYTE_ORDER_ASM)
    toolchain = _make_toolchain(toolchain_under_test.proc)
    patch_maker = PatchMaker(toolchain=toolchain, build_dir=build_dir)
    bom = patch_maker.make_bom(
        name="byte_order", source_list=[asm_path], object_list=[], header_dirs=[]
    )
    code_address, data_address = 0xFFC10000, 0xFFC20000
    segments = {}
    for o in bom.object_map.values():
        segments[o.path] = tuple(
            Segment(
                s.segment_name,
                code_address if s.segment_name == ".text" else data_address,
                0,
                s.is_entry,
                s.length,
                s.access_perms,
            )
            for s in o.segment_map.values()
            if s.segment_name in (".text", ".rodata")
        )
    fem = patch_maker.make_fem(
        [(bom, PatchRegionConfig("byte_order_patch", segments))],
        os.path.join(build_dir, "fem"),
    )
    # FEM segments are named after the BOM: .rbs_byte_order_text, .rbs_byte_order_rodata
    injected = {
        segment.segment_name.rsplit("_", 1)[-1]: data
        for segment, data in _segments_and_data(fem)
    }

    assert injected["text"][: len(CODE_BYTES)] == CODE_BYTES
    order = "big" if toolchain_under_test.proc.endianness is Endianness.BIG_ENDIAN else "little"
    assert injected["rodata"][:8] == (
        (0x11223344).to_bytes(4, order) + code_address.to_bytes(4, order)
    )


def test_code_segment_length(toolchain_under_test: ToolchainUnderTest):
    """
    A code segment keeps its length in the linked executable, also at an unaligned address.

    rx-elf-ld pads the code sections of big-endian executables to whole 32-bit words with zeros:
    5 bytes of code patched into the middle of a function would overwrite 3 bytes of the next
    instruction.
    """
    build_dir = tempfile.mkdtemp()
    asm_path = os.path.join(build_dir, "patch.rx.S")
    with open(asm_path, "w") as f:
        f.write("    .section .text\n    bra.a _trampoline\n    nop\n")  # 4 + 1 bytes
    toolchain = _make_toolchain(toolchain_under_test.proc)
    patch_maker = PatchMaker(
        toolchain=toolchain, build_dir=build_dir, base_symbols={"_trampoline": 0xFFC10000}
    )
    bom = patch_maker.make_bom(name="patch", source_list=[asm_path], object_list=[], header_dirs=[])
    patch_address = 0xFFC07AF1
    segments = {
        o.path: tuple(
            Segment(s.segment_name, patch_address, 0, s.is_entry, s.length, s.access_perms)
            for s in o.segment_map.values()
            if s.segment_name == ".text"
        )
        for o in bom.object_map.values()
    }
    fem = patch_maker.make_fem(
        [(bom, PatchRegionConfig("code_patch", segments))], os.path.join(build_dir, "fem")
    )
    ((segment, data),) = _segments_and_data(fem)
    assert segment.vm_address == patch_address
    assert data[:4] == bytes.fromhex("04") + (0xFFC10000 - patch_address).to_bytes(3, "little")
    assert data[4:] == b"\x03"
    assert not any(name.startswith("__rbs_end") for name in fem.executable.symbols)
