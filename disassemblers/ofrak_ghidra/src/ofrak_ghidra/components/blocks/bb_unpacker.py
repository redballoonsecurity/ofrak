import asyncio
import os
import re
import string
from collections import defaultdict
from typing import Tuple, Dict, Union, List, Iterable

from ofrak.core.architecture import ProgramAttributes
from ofrak_type.architecture import InstructionSet, InstructionSetMode
from ofrak.core.basic_block import BasicBlockUnpacker, BasicBlock
from ofrak.core.instruction import Instruction
from ofrak.resource import ResourceFactory, Resource
from ofrak.service.component_locator_i import ComponentLocatorInterface
from ofrak.service.data_service_i import DataServiceInterface
from ofrak.service.resource_service_i import ResourceServiceInterface
from ofrak_ghidra.components.blocks.unpackers import (
    RE_STRIP_PRECEDING_ZERO,
    RE_CPY_TO_MOV,
)
from ofrak_ghidra.constants import CORE_OFRAK_GHIDRA_SCRIPTS
from ofrak_ghidra.ghidra_model import OfrakGhidraMixin, OfrakGhidraScript
from ofrak_io.batch_manager import make_batch_manager

_GetInstructionsRequest = Tuple[Resource, int, int]
_GetInstructionsResult = List[Dict[str, Union[str, int]]]


class GhidraBasicBlockUnpacker(
    BasicBlockUnpacker,
    OfrakGhidraMixin,
):
    rate_limit = 1
    id = b"GhidraBasicBlockUnpacker"

    get_instructions_script = OfrakGhidraScript(
        os.path.join(CORE_OFRAK_GHIDRA_SCRIPTS, "GetInstructions.java"),
    )

    def __init__(
        self,
        resource_factory: ResourceFactory,
        data_service: DataServiceInterface,
        resource_service: ResourceServiceInterface,
        component_locator: ComponentLocatorInterface,
    ):
        self.batch_manager = make_batch_manager(self._handle_get_instructions_batch)
        super().__init__(resource_factory, data_service, resource_service, component_locator)

    async def unpack(self, resource: Resource, config=None):
        bb_view: BasicBlock = await resource.view_as(BasicBlock)
        bb_start_vaddr = bb_view.virtual_address
        instructions = await self.batch_manager.get_result(
            (
                resource,
                bb_start_vaddr,
                bb_start_vaddr + bb_view.size - 1,  # Ghidra is inclusive
            ),
        )
        program_attrs = await resource.analyze(ProgramAttributes)

        children_created = []
        for instruction in instructions:
            vaddr = instruction["instr_offset"]
            size = instruction["instr_size"]
            mnem, operands = _asm_fixups(
                instruction["mnem"].lower(), instruction["operands"].lower(), program_attrs
            )
            results = instruction["results"].split(",")
            regs_read = list()
            regs_written = list()
            # TODO A way to standardize register representations
            if all(item in results for item in ["CF", "PF", "ZF", "SF", "OF"]):
                regs_written.append("rflags")
            if all(item in results for item in ["RSP"]):
                regs_written.append("rsp")
                regs_read.append("rsp")

            for reg in instruction["regs_read"].lower().split(","):
                if reg not in regs_read and reg != "":
                    regs_read.append(reg)
            for reg in instruction["regs_written"].lower().split(","):
                if reg not in regs_written and reg != "":
                    regs_written.append(reg)

            mode_string = instruction.get("instr_mode", "NONE")
            mode = InstructionSetMode[mode_string]
            assert mode == bb_view.mode, (
                f"The instruction mode {mode.name} returned by Ghidra does not match the basic "
                f"block mode {bb_view.mode.name}."
            )

            instruction = Instruction(
                virtual_address=vaddr,
                size=size,
                mnemonic=mnem,
                operands=operands,
                mode=mode,
            )
            children_created.append(
                bb_view.create_child_region(instruction, additional_attributes=(program_attrs,))
            )
        await asyncio.gather(*children_created)

    async def _handle_get_instructions_batch(
        self, requests: Tuple[_GetInstructionsRequest, ...]
    ) -> Iterable[Tuple[_GetInstructionsRequest, _GetInstructionsResult]]:
        requests_by_resource = defaultdict(list)
        ghidra_project_resources_by_id = dict()
        for req in requests:
            resource, _, _ = req
            ghidra_project = await self.get_ghidra_project(resource)
            requests_by_resource[ghidra_project.resource.get_id()].append(req)
            ghidra_project_resources_by_id[ghidra_project.resource.get_id()] = resource

        all_results = []

        for resource_id, requests in requests_by_resource.items():
            resource = ghidra_project_resources_by_id[resource_id]
            bb_starts = ",".join(hex(bb_start) for _, bb_start, _ in requests)
            bb_ends = ",".join(hex(bb_end) for _, _, bb_end in requests)

            results = await self.get_instructions_script.call_script(resource, bb_starts, bb_ends)

            all_results.extend(zip(requests, results))

        return all_results


def _asm_fixups(
    base_mnemonic: str, base_operands: str, program_attrs: ProgramAttributes
) -> Tuple[str, str]:
    """
    Fix up an assembly instruction from Ghidra, so that the toolchain can assemble it.

    :param base_mnemonic: original mnemonic from Ghidra
    :param base_operands: original operands from Ghidra
    :param program_attrs: ProgramAttributes for the binary analyzed in Ghidra

    :return: fixed up assembly instruction
    """
    operands = base_operands.replace(",", ", ")
    operands = operands.replace("+ -", "- ")
    operands = re.sub(RE_STRIP_PRECEDING_ZERO, r"0x\1", operands)
    if program_attrs.isa is InstructionSet.ARM:
        # Convert the CPY Ghidra instruction to the more commonly used MOV instruction
        mnemonic = re.sub(RE_CPY_TO_MOV, "mov", base_mnemonic)
    elif program_attrs.isa is InstructionSet.M68K:
        # Convert the Ghidra assembly syntax (that corresponds to the manual's syntax) to AT&T syntax that the GNU toolchain uses
        mnemonic = base_mnemonic
        operands = operands.replace("sp", "%SP")
        operands = operands.replace("sr", "%SR")
        operands = operands.replace(" 0x", " #0x")
        operands = operands.replace(" -0x", " #-0x")
        for mnem in [
            "moveq",
            "mov3q",
            "subq",
            "cmpi",
            "addq",
            "cmpi",
            "addi",
            "ori",
            "subi",
            "stop",
        ]:
            if mnem in mnemonic:
                operands = re.sub(r"^0x", r"#0x", operands)

        operand_list = re.split("(,)", operands)
        operands = ""
        for operand in operand_list:
            if not "0x" in operand:
                operand = re.sub(r"a([0-7])", r"%A\1", operand)
                operand = re.sub(r"d([0-7])[bw]?", r"%D\1", operand)
            operands += operand
    elif program_attrs.isa is InstructionSet.RX:
        mnemonic = base_mnemonic
        # Branches, whose bare number operand is the target address, not an immediate
        branches = {
            "bra", "bsr", "beq", "bne", "bz", "bnz", "bgeu", "bc", "bltu", "bnc", "bgtu", "bleu",
            "bpz", "bn", "bge", "blt", "bgt", "ble", "bo", "bno",
        }  # fmt: skip
        # The stack pointer as a whole operand or in an indexed operand ("[ri, rb]"); "[sp]" in
        # "0xd0[sp]" or "[sp].l" is replaced separately
        sp_operands = {"sp": "r0", "[sp": "[r0", "sp]": "r0]"}
        operand_list = operands.split(", ")
        # Register ranges: "pushm r6, r12" -> "pushm r6-r12",
        # "rtsd #0x38, r6, r12" -> "rtsd #0x38, r6-r12"
        if mnemonic in ("pushm", "popm"):
            operand_list = ["-".join(operand_list)]
        elif mnemonic == "rtsd" and len(operand_list) == 3:
            operand_list = [operand_list[0], "-".join(operand_list[1:])]
        # The stack pointer is r0: "add #-0x1c, sp, sp" -> "add #-0x1c, r0, r0"
        operand_list = [
            sp_operands.get(operand, operand.replace("[sp]", "[r0]")) for operand in operand_list
        ]
        # Immediates have a "#", which Ghidra omits for some: "cmp 0x1, r3" -> "cmp #0x1, r3"
        if mnemonic.split(".")[0] not in branches:
            operand_list = [
                f"#{operand}" if _is_number(operand) else operand for operand in operand_list
            ]
        operands = ", ".join(operand_list)
    else:
        mnemonic = base_mnemonic
    return mnemonic, operands


def _is_number(operand: str) -> bool:
    """Whether ``operand`` is a decimal or hexadecimal number, e.g. "12", "0x1c" or "-0x1c"."""
    digits = operand[1:] if operand.startswith("-") else operand
    if digits.startswith("0x"):
        digits = digits[2:]
        return digits != "" and all(c in string.hexdigits for c in digits)
    return digits.isdigit()
