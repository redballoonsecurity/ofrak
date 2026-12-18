# Changelog
All notable changes to `ofrak-pyghidra` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased 0.2.0rc8](https://github.com/redballoonsecurity/ofrak/tree/master)

### Added
- Support PowerPC VLE: select Ghidra's VLE language for the `PPCVLE` sub-ISA, detect it in ELFs that have no `ProgramAttributes`, and set the `vle` context register before analysis when no loader set it ([#338](https://github.com/redballoonsecurity/ofrak/pull/338))
- Add a PyGhidra custom load analyzer to allow for loading programs with a custom layout ([#677](https://github.com/redballoonsecurity/ofrak/pull/677))
- Add detailed logging output and progress indicators to standalone analysis script ([#672](https://github.com/redballoonsecurity/ofrak/pull/672))

### Fixed
- Handle PowerPC instructions with an undefined VLE context value ([#757](https://github.com/redballoonsecurity/ofrak/pull/757))
- Fix Ghidra and pyghidra CodeRegion unpacker to take into account the base address that ghidra sets for PIE executables.([#627](https://github.com/redballoonsecurity/ofrak/pull/627))
- Fix auto discovery of `PyGhidraDecompilationAnalyzer` ([#650](https://github.com/redballoonsecurity/ofrak/pull/650))
- Fix redundant re-analysis of complex blocks in the standalone analysis script ([#672](https://github.com/redballoonsecurity/ofrak/pull/672))
- Pin Jpype1 (transitive dependency via PyGhidra) ([#736](https://github.com/redballoonsecurity/ofrak/pull/736))
- Pass `usedforsecurity=False` to non-cryptographic `hashlib` calls to prevent failures when Python links against FIPS OpenSSL ([#744](https://github.com/redballoonsecurity/ofrak/pull/744))
- Fix `sub_isa` being ignored when selecting a Ghidra language, which made every 32-bit ARM sub-ISA analyze as `ARM:LE:32:v8` and silently produced wrong disassembly and decompilation for Cortex-M firmware ([#756](https://github.com/redballoonsecurity/ofrak/pull/756))

### Changed
- Reduce the decompilation time of PyGhidra by reusing cached unpacking results. ([#623](https://github.com/redballoonsecurity/ofrak/pull/623))
- Improve `ofrak_pyghidra` decompilation: more strings and symbol names for cross-references in decompilation. ([#633](https://github.com/redballoonsecurity/ofrak/pull/633))
- Improve unpacking logic, error messages, and testing for `ofrak_pyghidra` auto analyzer ([#637](https://github.com/redballoonsecurity/ofrak/pull/637))

## 0.1.0 - 2025-07-25

### Added
Initial release. Hello world!
