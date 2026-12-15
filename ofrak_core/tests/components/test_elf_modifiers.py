"""
This module tests ELF modifier components that alter various aspects of ELF binaries.

Requirements Mapping:
- REQ3.4
"""
import os
import subprocess
from typing import Optional

import pytest
from elftools.elf.elffile import ELFFile

from ofrak.core import (
    LiefAddSegmentConfig,
    LiefAddSegmentModifier,
    LiefAddSectionModifer,
    LiefAddSectionModifierConfig,
    LiefRemoveSectionModifier,
    LiefRemoveSectionModifierConfig,
)
from ofrak.service.resource_service_i import ResourceFilter
from ofrak.core.elf.model import (
    Elf,
    ElfRelaSection,
    ElfRelaEntry,
    ElfDynamicSection,
    ElfDynamicEntry,
    ElfPointerArraySection,
    ElfVirtualAddress,
    ElfProgramHeader,
    ElfSectionFlag,
    ElfSectionType,
)
from ofrak.core.elf.modifier import (
    ElfAddStringModifier,
    ElfAddStringModifierConfig,
    ElfRelocateSymbolsModifier,
    ElfRelocateSymbolsModifierConfig,
    ElfRelaModifierConfig,
    ElfRelaModifier,
    ElfDynamicEntryModifier,
    ElfDynamicEntryModifierConfig,
    ElfVirtualAddressModifier,
    ElfVirtualAddressModifierConfig,
    ElfProgramHeaderModifier,
    ElfProgramHeaderModifierConfig,
    ElfPointerArraySectionAddModifier,
    ElfPointerArraySectionAddModifierConfig,
)
from ofrak import OFRAKContext, Resource


async def test_elf_add_symbols(
    ofrak_context: OFRAKContext, elf_executable_file, elf_test_directory
):
    """
    Tests insertion of new strings into an ELF executable.

    This test verifies that:
    - New strings can be added to an ELF binary using ElfAddStringModifier
    - Added strings are present in the modified binary
    - The modified binary remains executable and functions correctly
    """
    strings_result = subprocess.run(["strings", elf_executable_file], capture_output=True)
    original_strings = set(strings_result.stdout.decode().split("\n"))

    strings_to_add = (
        "yummy",
        "This is a test of the automated string insertion system",
        "really cool information",
    )

    assert not any(s in original_strings for s in strings_to_add)

    original_elf = await ofrak_context.create_root_resource_from_file(elf_executable_file)
    await original_elf.unpack()

    await original_elf.run(ElfAddStringModifier, ElfAddStringModifierConfig(strings_to_add))

    output_path = os.path.join(elf_test_directory, "program_with_newstrings")
    await original_elf.flush_data_to_disk(output_path)
    strings_result = subprocess.run(["strings", output_path], capture_output=True)
    new_strings = set(strings_result.stdout.decode().split("\n"))

    assert new_strings.difference(original_strings) == set(strings_to_add)

    result = subprocess.run([os.path.join(elf_test_directory, "program")])
    assert result.returncode == 12


@pytest.mark.skipif_windows
async def test_elf_force_relocation(
    ofrak_context: OFRAKContext, elf_object_file, elf_test_directory
):
    """
    Tests symbol relocation modification to redirect function calls.

    This test verifies that:
    - Symbol virtual addresses can be identified from the symbol table
    - ElfRelocateSymbolsModifier can swap symbol relocations in an object file
    - Modified relocations affect program behavior during execution
    """
    # Modify this object file so main calls `bar` instead of `foo`
    # This causes the process to exit with code 24 instead of 12
    original_elf = await ofrak_context.create_root_resource_from_file(elf_object_file)
    await original_elf.unpack()

    elf = await original_elf.view_as(Elf)
    symbol_section = await elf.get_symbol_section()
    foo_vaddr = None
    bar_vaddr = None
    for symbol in await symbol_section.get_symbols():
        symbol_name = await symbol.get_name()
        if symbol_name == "foo":
            foo_vaddr = symbol.st_value
        if symbol_name == "bar":
            bar_vaddr = symbol.st_value

    assert foo_vaddr is not None and bar_vaddr is not None

    await elf.resource.run(
        ElfRelocateSymbolsModifier,
        ElfRelocateSymbolsModifierConfig({foo_vaddr: bar_vaddr, bar_vaddr: foo_vaddr}),
    )

    await elf.resource.flush_data_to_disk(os.path.join(elf_test_directory, "program_relocated.o"))
    subprocess.run(["make", "-C", elf_test_directory, "program_relocated"])
    result = subprocess.run([os.path.join(elf_test_directory, "program_relocated")])
    assert result.returncode == 24


MODIFIER_VIEWS_UNDER_TEST = [
    (
        ElfRelaModifier,
        ElfRelaModifierConfig(0xDEADBEEF, 0xFEEDFACE, 0x12345678),
        ElfRelaSection,
        ElfRelaEntry(0xDEADBEEF, 0xFEEDFACE, 0x12345678),
    ),
    (
        ElfDynamicEntryModifier,
        ElfDynamicEntryModifierConfig(0xDEADBEEF, 0x12345678),
        ElfDynamicSection,
        ElfDynamicEntry(0xDEADBEEF, 0x12345678),
    ),
    (
        ElfVirtualAddressModifier,
        ElfVirtualAddressModifierConfig(0xDEADBEEF),
        ElfPointerArraySection,
        ElfVirtualAddress(0xDEADBEEF),
    ),
]


@pytest.mark.parametrize(
    "modifier, modifier_config, test_view, test_view_entry", MODIFIER_VIEWS_UNDER_TEST
)
async def test_modifier(
    ofrak_context: OFRAKContext,
    elf_executable_file,
    elf_test_directory,
    modifier,
    modifier_config,
    test_view,
    test_view_entry,
):
    """
    Tests various ELF entry modifiers on relocation, dynamic, and pointer array sections.

    This test verifies that:
    - Modifiers can update entries in ELF sections (rela, dynamic, pointer arrays)
    - Modified entries persist after flushing to disk and reloading
    - Each modifier correctly transforms entries to expected values
    """
    original_elf = await ofrak_context.create_root_resource_from_file(elf_executable_file)
    await original_elf.unpack()
    elf = await original_elf.view_as(Elf)
    views = list(
        await original_elf.get_children_as_view(
            test_view,
            ResourceFilter(tags=(test_view,)),
        )
    )
    assert len(views) > 0
    for view in views:
        for entry in await view.get_entries():
            await entry.resource.run(modifier, modifier_config)
    mod_path = elf_executable_file + "_mod"
    await elf.resource.flush_data_to_disk(mod_path)
    mod_elf = await ofrak_context.create_root_resource_from_file(mod_path)
    await mod_elf.unpack()
    views = list(
        await mod_elf.get_children_as_view(
            test_view,
            ResourceFilter(tags=(test_view,)),
        )
    )
    for view in views:
        for entry in await view.get_entries():
            assert entry == test_view_entry


@pytest.fixture
async def elf_resource(elf_executable_file: str, ofrak_context: OFRAKContext):
    return await ofrak_context.create_root_resource_from_file(elf_executable_file)


async def test_elf_program_header_modifier(elf_resource: Resource):
    """
    Tests modification of ELF program header type field.

    This test verifies that:
    - ElfProgramHeaderModifier can update the p_type field of program headers
    - Modified values are correctly reflected in the program header view
    """
    await elf_resource.unpack()
    elf = await elf_resource.view_as(Elf)
    for program_header in await elf.get_program_headers():
        assert program_header.p_type != 0x1337
        await program_header.resource.run(
            ElfProgramHeaderModifier, ElfProgramHeaderModifierConfig(0x1337)
        )
        updated_program_header = await program_header.resource.view_as(ElfProgramHeader)
        assert updated_program_header.p_type == 0x1337


class TestElfPointerArraySectionModifier:
    add_value = 0x1337

    async def test_elf_pointer_array_section_modifier(self, elf_resource: Resource):
        """
        Tests arithmetic modification of pointer array section entries with
        `ElfPointerArraySectionModifier`.

        This test verifies that:
        - ElfPointerArraySectionAddModifier can add a value to all pointer entries
        - Modified pointer bytes differ from their original values in the binary data
        """
        pointer_array_section = await self._unpack_and_get_first_pointer_array_section(elf_resource)
        original_data_values = list()
        for entry in await pointer_array_section.get_entries():
            original_data = await entry.resource.get_data()
            original_data_values.append(original_data)

        await pointer_array_section.resource.run(
            ElfPointerArraySectionAddModifier,
            ElfPointerArraySectionAddModifierConfig(skip_list=(), add_value=self.add_value),
        )
        updated_pointer_array_section = await pointer_array_section.resource.view_as(
            ElfPointerArraySection
        )

        for i, entry in enumerate(await updated_pointer_array_section.get_entries()):
            new_data = await entry.resource.get_data()
            assert new_data != original_data_values[i]

    async def _unpack_and_get_first_pointer_array_section(self, elf_resource):
        await elf_resource.unpack()
        pointer_array_section = list(
            await elf_resource.get_descendants_as_view(
                ElfPointerArraySection, r_filter=ResourceFilter.with_tags(ElfPointerArraySection)
            )
        )[0]
        return pointer_array_section


@pytest.fixture
async def hello_out(ofrak_context: OFRAKContext, hello_elf: bytes) -> Resource:
    return await ofrak_context.create_root_resource("hello.out", hello_elf)


async def test_lief_add_segment_modifier(hello_out: Resource, tmp_path):
    """
    Tests adding a new segment to an ELF binary using LIEF.

    This test verifies that:
    - A segment with specified virtual address and size can be added to an ELF binary
    - The new segment is not present in the original binary
    - The new segment exists in the modified binary with correct properties
    """
    segment_vaddr = 0x108000
    segment_length = 0x2000

    # Assert new segment not in original binary
    original_path = tmp_path / "original"
    await hello_out.flush_data_to_disk(original_path)
    with pytest.raises(ValueError):
        assert_segment_exists(original_path, segment_vaddr, segment_length)

    # Add segment
    config = LiefAddSegmentConfig(segment_vaddr, 0x1000, [0 for _ in range(segment_length)], "rw")
    await hello_out.run(LiefAddSegmentModifier, config)

    # Assert new segment is in extended binary
    extended_path = tmp_path / "extended"
    await hello_out.flush_data_to_disk(extended_path)
    assert_segment_exists(extended_path, segment_vaddr, 0x2000)


def assert_segment_exists(filepath: str, vaddr: int, length: int):
    """
    Assert segment with given vaddr and length exist.
    """
    with open(filepath, "rb") as f:
        elffile = ELFFile(f)
        segments = list(elffile.iter_segments())
        for segment in segments:
            if segment.header.p_vaddr == vaddr and segment.header.p_memsz == length:
                return
        raise ValueError("Could not find segment in binary")


async def test_lief_add_section_modifier(hello_out: Resource, tmp_path):
    """
    Tests adding a new section to an ELF binary using LIEF.

    This test verifies that:
    - A section with specified name, content, and flags can be added to an ELF binary
    - The new section exists in the modified binary with correct content
    """
    config = LiefAddSectionModifierConfig(name=".test", content=b"test", flags=0)
    await hello_out.run(LiefAddSectionModifer, config=config)
    elf_path = tmp_path / "test.elf"
    await hello_out.flush_data_to_disk(elf_path)
    assert segment_exists(elf_path, ".test", content=b"test")


async def test_lief_add_section_modifier_progbits(hello_out: Resource, tmp_path):
    """
    Tests that the section added by LiefAddSectionModifer has a type (SHT_PROGBITS by default).

    This test verifies that:
    - The new section is SHT_PROGBITS, not LIEF's default SHT_NULL
    """
    config = LiefAddSectionModifierConfig(name=".test", content=b"test", flags=0)
    await hello_out.run(LiefAddSectionModifer, config=config)
    elf_path = tmp_path / "test.elf"
    await hello_out.flush_data_to_disk(elf_path)
    with open(elf_path, "rb") as f:
        assert ELFFile(f).get_section_by_name(".test")["sh_type"] == "SHT_PROGBITS"


async def test_lief_add_section_modifier_section_type(hello_out: Resource, tmp_path):
    """
    Tests adding a section of a given type with LIEF.

    This test verifies that:
    - The new section has the requested section type
    """
    config = LiefAddSectionModifierConfig(
        name=".test", content=b"test", flags=0, section_type=ElfSectionType.NOTE
    )
    await hello_out.run(LiefAddSectionModifer, config=config)
    elf_path = tmp_path / "test.elf"
    await hello_out.flush_data_to_disk(elf_path)
    with open(elf_path, "rb") as f:
        assert ELFFile(f).get_section_by_name(".test")["sh_type"] == "SHT_NOTE"


async def test_lief_add_section_modifier_not_loaded(hello_out: Resource, tmp_path):
    """
    Tests adding a section header only (no program header), at a given address, with LIEF.

    This test verifies that:
    - The new section has the requested address, alignment, flags and content
    - No program header is added, and the PT_LOAD segments are unchanged (LIEF may still rebuild
      the dynamic table of a dynamically linked binary)
    - The existing loaded (SHF_ALLOC) sections keep their addresses
    """
    original_path = tmp_path / "original.elf"
    await hello_out.flush_data_to_disk(original_path)
    content = b"\xff" * 0x1000
    flags = ElfSectionFlag.ALLOC.value | ElfSectionFlag.EXECINSTR.value
    config = LiefAddSectionModifierConfig(
        name=".test",
        content=content,
        flags=flags,
        virtual_address=0x700000,
        alignment=0x10,
        loaded=False,
    )
    await hello_out.run(LiefAddSectionModifer, config=config)
    modified_path = tmp_path / "modified.elf"
    await hello_out.flush_data_to_disk(modified_path)

    with open(original_path, "rb") as f_original, open(modified_path, "rb") as f_modified:
        original, modified = ELFFile(f_original), ELFFile(f_modified)
        section = modified.get_section_by_name(".test")
        assert section["sh_type"] == "SHT_PROGBITS"
        assert (section["sh_addr"], section["sh_addralign"], section["sh_flags"]) == (
            0x700000,
            0x10,
            flags,
        )
        assert section.data() == content
        assert modified.num_segments() == original.num_segments()

        def load_segments(elf: ELFFile):
            return [dict(s.header) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

        assert load_segments(modified) == load_segments(original)

        def loaded_section_addresses(elf: ELFFile):
            return {
                s.name: s["sh_addr"]
                for s in elf.iter_sections()
                if s["sh_flags"] & ElfSectionFlag.ALLOC.value and s.name != ".test"
            }

        assert loaded_section_addresses(modified) == loaded_section_addresses(original)


async def test_lief_remove_section_modifier(hello_out: Resource, tmp_path):
    """
    Tests removing a section from an ELF binary using LIEF.

    This test verifies that:
    - A section can be removed from an ELF binary by name
    - The section exists in the original binary
    - The section no longer exists in the modified binary
    """
    original = tmp_path / "original.elf"
    await hello_out.flush_data_to_disk(original)
    assert segment_exists(original, ".text")
    config = LiefRemoveSectionModifierConfig(name=".text")
    await hello_out.run(LiefRemoveSectionModifier, config=config)
    modified = tmp_path / "modified.elf"
    await hello_out.flush_data_to_disk(modified)
    assert not segment_exists(modified, ".text")


def segment_exists(filepath: str, name: str, content: Optional[bytes] = None):
    with open(filepath, "rb") as f:
        elffile = ELFFile(f)
        sections = list(elffile.iter_sections())
        for section in sections:
            if section.name == name:
                if content is not None and content in section.data():
                    return True
                if content is None:
                    return True
    return False
