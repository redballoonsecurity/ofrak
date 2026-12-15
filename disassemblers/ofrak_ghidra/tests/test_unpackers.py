"""
Test the unpacking functionality of OFRAK with Ghidra backend.

Requirements Mapping:
- REQ1.2
- REQ2.3
"""
import os
from typing import Tuple, Dict

import pytest

from ofrak import OFRAKContext
from ofrak_type import BitWidth, Endianness, InstructionSet, SubInstructionSet
from ofrak_type.architecture import InstructionSetMode
from ofrak.core.architecture import ProgramAttributes
from ofrak_ghidra.components.blocks.bb_unpacker import _asm_fixups
from ofrak.core.instruction import Instruction
from ofrak.resource import Resource
from ofrak.core.code_region import CodeRegion
from ofrak.service.resource_service_i import ResourceFilter, ResourceSort
from pytest_ofrak.patterns.basic_block_unpacker import (
    BasicBlockUnpackerUnpackAndVerifyPattern,
)
from pytest_ofrak.patterns.code_region_unpacker import (
    CodeRegionUnpackAndVerifyPattern,
)
from pytest_ofrak.patterns.complex_block_unpacker import (
    ComplexBlockUnpackerUnpackAndVerifyPattern,
    ComplexBlockUnpackerTestCase,
)

ASSETS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "assets"))


class TestGhidraCodeRegionUnpackAndVerify(CodeRegionUnpackAndVerifyPattern):
    """
    Test code region unpacking with Ghidra backend (REQ1.2).

    This test verifies that:
    - Code regions can be successfully unpacked
    - The unpacking process works correctly with the Ghidra backend

    See `CodeRegionUnpackAndVerifyPattern` for more details on test cases.
    """


class TestGhidraComplexBlockUnpackAndVerify(ComplexBlockUnpackerUnpackAndVerifyPattern):
    """
    Test complex block unpacking with Ghidra backend (REQ1.2).

    This test verifies that:
    - Complex blocks can be successfully unpacked
    - The unpacking process works correctly with the Ghidra backend
    - Special handling for PIE binaries is correct
    """

    @pytest.fixture
    async def expected_results(self, unpack_verify_test_case: ComplexBlockUnpackerTestCase) -> Dict:
        if unpack_verify_test_case.binary_md5_digest == "fc7a6b95d993f955bd92f2bef2699dd0":
            return self._fixup_test_case_for_pie(
                unpack_verify_test_case.expected_results,
                pie_base_vaddr=0x10000,
            )

        return unpack_verify_test_case.expected_results

    @pytest.fixture
    async def optional_results(self, unpack_verify_test_case: ComplexBlockUnpackerTestCase):
        if unpack_verify_test_case.binary_md5_digest == "fc7a6b95d993f955bd92f2bef2699dd0":
            return set(
                self._fixup_test_case_for_pie(
                    {vaddr: [] for vaddr in unpack_verify_test_case.optional_results},
                    pie_base_vaddr=0x10000,
                ).keys()
            )

        return unpack_verify_test_case.optional_results


class TestGhidraBasicBlockUnpackAndVerify(BasicBlockUnpackerUnpackAndVerifyPattern):
    """
    Test basic block unpacking with Ghidra backend (REQ1.2).

    This test verifies that:
    - Basic blocks can be successfully unpacked
    - The unpacking process works correctly with the Ghidra backend
    """


INSTRUCTION_MODE_TEST_CASES = [
    ("fib", InstructionSetMode.NONE),
    ("fib_thumb", InstructionSetMode.THUMB),
]


@pytest.fixture(params=INSTRUCTION_MODE_TEST_CASES, ids=lambda tc: tc[0])
async def test_case(
    ghidra_components: None, ofrak_context: OFRAKContext, request
) -> Tuple[Resource, InstructionSetMode]:
    binary_name, mode = request.param
    binary_path = os.path.join(ASSETS_DIR, binary_name)
    resource = await ofrak_context.create_root_resource_from_file(binary_path)
    return resource, mode


async def test_instruction_mode(test_case: Tuple[Resource, InstructionSetMode]):
    """
    Test instruction mode handling with different architectures (REQ2.3).

    This test verifies that:
    - Instructions are correctly identified with their expected instruction set mode
    - The unpacking process properly handles different architecture modes
    """
    root_resource, mode = test_case
    await root_resource.unpack_recursively()
    instructions = list(
        await root_resource.get_descendants_as_view(
            Instruction, r_filter=ResourceFilter.with_tags(Instruction)
        )
    )
    # Using "any" instead of "all" because not 100% of the basic blocks in a binary compiled with
    # "-mthumb" are in THUMB mode. This is testing (de)serialization of Ghidra analysis,
    # so all that matters is that we're seeing some instructions of the expected type
    assert any(instruction.mode == mode for instruction in instructions), (
        f"None of the instructions in {root_resource.get_id().hex()} had the expected instruction "
        f"set mode of {mode.name}."
    )


@pytest.fixture
async def program_resource(ofrak_context: OFRAKContext):
    # program compiled from examples/src
    return await ofrak_context.create_root_resource_from_file(
        os.path.join(os.path.dirname(__file__), "assets/program")
    )


async def test_PIE_code_regions(program_resource):
    """
    Test PIE code region handling with Ghidra backend (REQ2.3).

    This test verifies that:
    - PIE binaries are loaded at the correct address in Ghidra
    - Code regions are created at the right virtual addresses
    """
    await program_resource.unpack()
    code_regions = await program_resource.get_descendants_as_view(
        v_type=CodeRegion, r_filter=ResourceFilter(tags=[CodeRegion])
    )
    for i in range(0, len(code_regions)):
        await code_regions[i].resource.unpack()

    code_regions = await program_resource.get_descendants_as_view(
        v_type=CodeRegion,
        r_filter=ResourceFilter(tags=[CodeRegion]),
        r_sort=ResourceSort(CodeRegion.VirtualAddress),
    )
    assert len(code_regions) == 5
    assert code_regions[0].virtual_address == 0x101000 and code_regions[0].size == 0x17
    assert code_regions[1].virtual_address == 0x101020 and code_regions[1].size == 0x20
    assert code_regions[2].virtual_address == 0x101040 and code_regions[2].size == 0x8
    assert code_regions[3].virtual_address == 0x101050 and code_regions[3].size == 0x103
    assert code_regions[4].virtual_address == 0x101154 and code_regions[4].size == 0x9


RX = ProgramAttributes(
    InstructionSet.RX, SubInstructionSet.RXv2, BitWidth.BIT_32, Endianness.BIG_ENDIAN, None
)


@pytest.mark.parametrize(
    "ghidra, expected",
    [
        # Register ranges, stack pointer and immediates in GNU assembler syntax
        (("pushm", "r6,r12"), ("pushm", "r6-r12")),
        (("popm", "r1,r3"), ("popm", "r1-r3")),
        (("rtsd", "#0x38,r6,r12"), ("rtsd", "#0x38, r6-r12")),
        (("rtsd", "#0x8"), ("rtsd", "#0x8")),
        (("add", "#-0x1c,sp,sp"), ("add", "#-0x1c, r0, r0")),
        (("mov.l", "0xd0[sp],r1"), ("mov.l", "0xd0[r0], r1")),
        (("mov.l", "[r4,sp],r1"), ("mov.l", "[r4, r0], r1")),
        (("mvtc", "#0x1f9d8,usp"), ("mvtc", "#0x1f9d8, usp")),
        (("cmp", "0x1,r3"), ("cmp", "#0x1, r3")),
        (("mov.l", "0x40,0x14[r7]"), ("mov.l", "#0x40, 0x14[r7]")),
        (("mvtipl", "0xe"), ("mvtipl", "#0xe")),
        (("btst", "0x10,r5"), ("btst", "#0x10, r5")),
        # Branch targets are addresses, not immediates
        (("bsr.a", "0xffc1e1c0"), ("bsr.a", "0xffc1e1c0")),
        (("beq.b", "0xffc00010"), ("beq.b", "0xffc00010")),
    ],
)
def test_rx_asm_fixups(ghidra, expected):
    """
    Test that RX instructions from Ghidra are converted to GNU assembler syntax.
    """
    assert _asm_fixups(*ghidra, RX) == expected
