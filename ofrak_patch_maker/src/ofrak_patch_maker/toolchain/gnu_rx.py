import logging
import os
from dataclasses import replace
from typing import Dict, List, Optional, Tuple

from ofrak_patch_maker.binary_parser.gnu import GNU_ELF_Parser
from ofrak_patch_maker.toolchain.gnu import Abstract_GNU_Toolchain
from ofrak_patch_maker.toolchain.model import Segment, ToolchainConfig
from ofrak_type.symbol_type import LinkableSymbolType
from ofrak_type.architecture import ArchInfo, InstructionSet, SubInstructionSet
from ofrak_type.endianness import Endianness

_RX_ISA_VERSIONS = {
    SubInstructionSet.RXv1: "v1",
    SubInstructionSet.RXv2: "v2",
    SubInstructionSet.RXv3: "v3",
}

# GNURX hardcodes Renesas section names for the default sections; the rest of OFRAK expects the
# usual ELF names (e.g. FunctionReplacementModifier places code via ".text"). A partial link merges
# them into the ELF-named sections, which may already exist in the object.
_MERGE_RENESAS_SECTIONS_SCRIPT = """SECTIONS
{
    .text : { *(.text) *(P) }
    .rodata : { *(.rodata) *(C) *(C_1) *(C_2) }
    .data : { *(.data) *(D) *(D_1) *(D_2) }
    .bss : { *(.bss) *(B) *(B_1) *(B_2) }
}
"""
_RENESAS_SECTIONS = {
    ".text": ("P",),
    ".rodata": ("C", "C_1", "C_2"),
    ".data": ("D", "D_1", "D_2"),
    ".bss": ("B", "B_1", "B_2"),
}

# Big-endian executables: symbol marking the end of each output section's contents (see
# GNURX_14_Toolchain.ld_generate_section). The name has dots, so linker include files skip it.
_SECTION_END_SYMBOL_PREFIX = "__rbs_end"


class GNURX_14_Toolchain(Abstract_GNU_Toolchain):
    """
    GCC for Renesas RX (GNURX 14.2), which unlike upstream GCC generates RXv2/RXv3 code.

    The ISA version comes from `processor.sub_isa` (`SubInstructionSet.RXv1`/`RXv2`/`RXv3`) and
    can be overridden with `compiler_target`/`assembler_target` (`"v1"`, `"v2"` or `"v3"`).
    After compiling/assembling, GNURX's Renesas sections (`P`, `C`, `D`, `B`, ...) are merged into
    `.text`, `.rodata`, `.data` and `.bss`.

    The data endianness comes from `processor.endianness` (RX instructions are always little
    endian): a big-endian processor builds for MDE = big endian (`-mbig-endian-data`), and the
    executables hold their code in instruction order (the instruction stream at each address), at
    its real length. A big-endian RX memory image stores each instruction word byte-reversed
    (instruction byte A at address A ^ 3; data is stored as is): inject the executables with
    `ofrak.core.patch_maker.rx_modifiers.SegmentInjectorModifierRX`, which writes code segments in
    that layout.
    """

    binary_file_parsers = [GNU_ELF_Parser()]

    def __init__(
        self,
        processor: ArchInfo,
        toolchain_config: ToolchainConfig,
        logger: logging.Logger = logging.getLogger(__name__),
    ):
        super().__init__(processor, toolchain_config, logger=logger)

        if self._config.relocatable:
            raise ValueError("-pie is not supported by rx-elf-ld")

        if self._compiler_target is not None:
            self._compiler_flags.append(f"-misa={self._compiler_target}")
            self._preprocessor_flags.append(f"-misa={self._compiler_target}")
        if self._config.compiler_cpu:
            self._compiler_flags.append(f"-mcpu={self._config.compiler_cpu}")
            self._preprocessor_flags.append(f"-mcpu={self._config.compiler_cpu}")

        if self._assembler_target is not None:
            self._assembler_flags.append(f"-misa={self._assembler_target}")
        if self._config.assembler_cpu:
            self._assembler_flags.append(f"-mcpu={self._config.assembler_cpu}")

        # Code is always little endian on RX; only data endianness is selectable (MDE).
        #
        # rx-elf-ld writes a little-endian ELF unless told otherwise, even from big-endian
        # objects, so the output format is always explicit. Relocatable objects keep their code in
        # instruction order, but binutils stores the code sections of big-endian executables
        # byte-swapped in 32-bit words (elf32-rx.c: the memory image layout, as in the Renesas
        # tools) and swaps them back when it reads them. That swap is by address over whole words,
        # which cannot represent a patch of a few bytes inside existing code, so
        # executables are linked with binutils' non-swapping big-endian target, elf32-rx-be-ns:
        # OFRAK takes segment contents straight from the file (SegmentInjectorModifierConfig.from_fem)
        # and gets the instruction stream at each address.
        if processor.endianness is Endianness.BIG_ENDIAN:
            data_endian = "-mbig-endian-data"
            self._object_format = "elf32-rx-be"
            self._linker_flags.append("--oformat=elf32-rx-be-ns")
        else:
            data_endian = "-mlittle-endian-data"
            self._object_format = "elf32-rx-le"
            self._linker_flags.append("--oformat=elf32-rx-le")
        self._compiler_flags.append(data_endian)
        self._preprocessor_flags.append(data_endian)
        self._assembler_flags.append(data_endian)

        if not self._config.hard_float:
            self._compiler_flags.append("-nofpu")
            self._preprocessor_flags.append("-nofpu")

        # GNURX defaults to -fcommon (upstream GCC defaults to -fno-common since GCC 10): tentative
        # definitions (`int x;`) would become COMMON symbols, which the PatchMaker linker scripts
        # do not place.
        self._compiler_flags.append("-fno-common")
        # GCC 14 made passing an integer as a pointer an error; keep it a warning, as in the other
        # GNU toolchains (GCC 10).
        self._compiler_flags.append("-Wno-error=int-conversion")

    @property
    def name(self) -> str:
        return "GNURX_14"

    @property
    def segment_alignment(self) -> int:
        return 4

    @staticmethod
    def _isa_version(processor: ArchInfo) -> Optional[str]:
        if processor.sub_isa is None:
            return None
        if processor.sub_isa not in _RX_ISA_VERSIONS:
            raise ValueError(f"Unsupported RX sub-ISA {processor.sub_isa.name}")
        return _RX_ISA_VERSIONS[processor.sub_isa]

    def _get_assembler_target(self, processor: ArchInfo) -> Optional[str]:
        if processor.isa is not InstructionSet.RX:
            raise ValueError(
                f"The GNURX toolchain does not support ISAs which are not RX; "
                f"given ISA {processor.isa.name}"
            )
        if self._config.assembler_target:
            return self._config.assembler_target
        return self._isa_version(processor)

    def _get_compiler_target(self, processor: ArchInfo) -> Optional[str]:
        if self._config.compiler_target:
            return self._config.compiler_target
        return self._isa_version(processor)

    def _merge_renesas_sections(self, object_path: str) -> None:
        if self._big_endian and self._rename_renesas_sections(object_path):
            return
        script_path = object_path + ".sections.ld"
        merged_path = object_path + ".merged"
        with open(script_path, "w") as f:
            f.write(_MERGE_RENESAS_SECTIONS_SCRIPT)
        self._execute_tool(
            self._linker_path,
            ["-r", f"--oformat={self._object_format}", "-T", script_path],
            [object_path],
            out_file=merged_path,
        )
        os.replace(merged_path, object_path)
        os.remove(script_path)

    def _rename_renesas_sections(self, object_path: str) -> bool:
        """
        Merge the Renesas sections by renaming them, when each ELF-named section gets at most one
        non-empty input; return False if a partial link is needed.

        rx-elf-ld pads the code sections of a big-endian output to a multiple of 4 bytes, also in a
        partial link: 5 bytes of code would become 8 bytes. objcopy keeps the sizes. When both
        ".text" and "P" hold code (e.g. a C function placed with __attribute__((section(".text")))
        next to other functions), the partial link pads the merged code: a warning is logged.
        """
        sizes = {
            segment.segment_name: segment.length
            for segment in super().get_bin_file_segments(object_path)
        }
        args = []
        for name, renesas_names in _RENESAS_SECTIONS.items():
            present = [n for n in (name, *renesas_names) if n in sizes]
            non_empty = [n for n in present if sizes[n] > 0]
            if len(non_empty) > 1:
                if name == ".text":
                    self._logger.warning(
                        f"{object_path}: code in {' and '.join(non_empty)} is merged by a partial "
                        f"link, which pads it to a multiple of 4 bytes with zeros (big-endian data): "
                        f"if this code is placed in existing code, the padding overwrites the bytes "
                        f"after it. Put all the code in one section to keep its real length."
                    )
                return False
            if non_empty and non_empty[0] != name:
                args += [f"--remove-section={n}" for n in present if n != non_empty[0]]
                args.append(f"--rename-section={non_empty[0]}={name}")
            else:
                args += [f"--remove-section={n}" for n in present if n in renesas_names]
        if args:
            # rx-elf-objcopy, next to rx-elf-ld
            objcopy_path = self._linker_path[: -len("ld")] + "objcopy"
            self._execute_tool(objcopy_path, args, [object_path])
        return True

    @property
    def _big_endian(self) -> bool:
        return self._processor.endianness is Endianness.BIG_ENDIAN

    @staticmethod
    def ld_generate_section(
        object_path: str,
        segment_name: str,
        memory_region_name: str,
        segment_is_bss: bool,
    ) -> str:
        """
        rx-elf-ld pads every code section of a big-endian executable to a multiple of 4 bytes
        (elf32-rx.c, rx_final_link), with zeros. Code patched into the middle of existing code
        would overwrite up to 3 bytes of the following instruction, so mark where the section
        contents end; get_bin_file_segments restores the real length of big-endian executables.
        The marker is also added for little endian (a static method has no endianness), where it
        is not used; get_bin_file_symbols hides it in both cases.
        """
        section = Abstract_GNU_Toolchain.ld_generate_section(
            object_path, segment_name, memory_region_name, segment_is_bss
        )
        output_section = section.split()[0]
        head, tail = section.rsplit("\n    }", 1)
        return f'{head}\n        "{_SECTION_END_SYMBOL_PREFIX}{output_section}" = .;\n    }}{tail}'

    def get_bin_file_segments(self, path: str) -> Tuple[Segment, ...]:
        segments = super().get_bin_file_segments(path)
        if not self._big_endian:
            return segments
        ends = self._get_section_end_symbols(path)
        trimmed = []
        for segment in segments:
            end = ends.get(segment.segment_name)
            if end is not None and segment.vm_address <= end < segment.vm_address + segment.length:
                segment = replace(segment, length=end - segment.vm_address)
            trimmed.append(segment)
        return tuple(trimmed)

    def get_bin_file_symbols(
        self, executable_path: str
    ) -> Dict[str, Tuple[int, LinkableSymbolType]]:
        return {
            name: value
            for name, value in super().get_bin_file_symbols(executable_path).items()
            if not name.startswith(_SECTION_END_SYMBOL_PREFIX)
        }

    def _get_section_end_symbols(self, path: str) -> Dict[str, int]:
        symbols = super().get_bin_file_symbols(path)
        return {
            name[len(_SECTION_END_SYMBOL_PREFIX) :]: address
            for name, (address, _) in symbols.items()
            if name.startswith(_SECTION_END_SYMBOL_PREFIX)
        }

    def compile(self, c_file: str, header_dirs: List[str], out_dir: str = ".") -> str:
        object_path = super().compile(c_file, header_dirs, out_dir)
        self._merge_renesas_sections(object_path)
        return object_path

    def assemble(self, asm_file: str, header_dirs: List[str], out_dir: str = "."):
        object_path = super().assemble(asm_file, header_dirs, out_dir)
        self._merge_renesas_sections(object_path)
        return object_path
