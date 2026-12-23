# @runtime PyGhidra
# ^-- required for ghidra, ignored by all others

# Generated script file by Il2CppInspectorRedux - https://github.com/LukeFZ (Original Il2CppInspector by http://www.djkaty.com - https://github.com/djkaty)
# Target Unity version: 2023.2.0 - 6000.6.0a6

import json
import os
from datetime import datetime
from typing import Union
import abc


class BaseStatusHandler(abc.ABC):
    def initialize(self):
        pass

    def shutdown(self):
        pass

    def update_step(self, name: str, max_items: int = 0):
        print(name)

    def update_progress(self, progress: int = 1):
        pass

    def was_cancelled(self):
        return False


class BaseDisassemblerInterface(abc.ABC):
    supports_fake_string_segment: bool = False

    @abc.abstractmethod
    def get_script_directory(self) -> str:
        return ""

    @abc.abstractmethod
    def on_start(self):
        pass

    @abc.abstractmethod
    def on_finish(self):
        pass

    @abc.abstractmethod
    def define_function(self, address: int, end: Union[int, None] = None):
        pass

    @abc.abstractmethod
    def define_data_array(self, address: int, type: str, count: int):
        pass

    @abc.abstractmethod
    def set_data_type(self, address: int, type: str):
        pass

    @abc.abstractmethod
    def set_function_type(self, address: int, type: str):
        pass

    @abc.abstractmethod
    def set_data_comment(self, address: int, cmt: str):
        pass

    @abc.abstractmethod
    def set_function_comment(self, address: int, cmt: str):
        pass

    @abc.abstractmethod
    def set_data_name(self, address: int, name: str):
        pass

    @abc.abstractmethod
    def set_function_name(self, address: int, name: str):
        pass

    @abc.abstractmethod
    def add_cross_reference(self, from_address: int, to_address: int):
        pass

    @abc.abstractmethod
    def import_c_typedef(self, type_def: str):
        pass

    # optional
    def add_function_to_group(self, address: int, group: str):
        pass

    def cache_function_types(self, function_types: list[str]):
        pass

    # only required if supports_fake_string_segment == True
    def create_fake_segment(self, name: str, size: int) -> int:
        return 0

    def write_string(self, address: int, value: str) -> int:
        return 0

    def write_address(self, address: int, value: int):
        pass


class ScriptContext:
    _backend: BaseDisassemblerInterface
    _status: BaseStatusHandler

    def __init__(
        self, backend: BaseDisassemblerInterface, status: BaseStatusHandler
    ) -> None:
        self._backend = backend
        self._status = status

    def from_hex(self, addr: str):
        return int(addr, 0)

    def parse_address(self, d: dict):
        return self.from_hex(d["virtualAddress"])

    def define_il_method(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.set_function_name(addr, definition["name"])
        self._backend.set_function_type(addr, definition["signature"])
        self._backend.set_function_comment(addr, definition["dotNetSignature"])
        self._backend.add_function_to_group(addr, definition["group"])

    def define_il_method_info(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.set_data_type(addr, r"struct MethodInfo *")
        self._backend.set_data_name(addr, definition["name"])
        self._backend.set_data_comment(addr, definition["dotNetSignature"])
        if "methodAddress" in definition:
            method_addr = self.from_hex(definition["methodAddress"])
            self._backend.add_cross_reference(method_addr, addr)

    def define_cpp_function(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.set_function_name(addr, definition["name"])
        self._backend.set_function_type(addr, definition["signature"])

    def define_string(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.set_data_type(addr, r"struct String *")
        self._backend.set_data_name(addr, definition["name"])
        self._backend.set_data_comment(addr, definition["string"])

    def define_field(
        self, addr: str, name: str, type: str, il_type: Union[str, None] = None
    ):
        address = self.from_hex(addr)
        self._backend.set_data_type(address, type)
        self._backend.set_data_name(address, name)
        if il_type is not None:
            self._backend.set_data_comment(address, il_type)

    def define_field_from_json(self, definition: dict):
        self.define_field(
            definition["virtualAddress"],
            definition["name"],
            definition["type"],
            definition["dotNetType"],
        )

    def define_array(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.define_data_array(
            addr, definition["type"], int(definition["count"])
        )
        self._backend.set_data_name(addr, definition["name"])

    def define_field_with_value(self, definition: dict):
        addr = self.parse_address(definition)
        self._backend.set_data_name(addr, definition["name"])
        self._backend.set_data_comment(addr, definition["value"])

    def process_metadata(self, metadata: dict):
        # Function boundaries
        function_addresses = metadata["functionAddresses"]
        function_addresses.sort()
        count = len(function_addresses)

        self._status.update_step("Processing function boundaries", count)
        for i in range(count):
            start = self.from_hex(function_addresses[i])
            if start == 0:
                self._status.update_progress()
                continue

            end = self.from_hex(function_addresses[i + 1]) if i + 1 != count else None

            self._backend.define_function(start, end)
            self._status.update_progress()

        # Method definitions
        self._status.update_step(
            "Processing method definitions", len(metadata["methodDefinitions"])
        )
        self._backend.cache_function_types(
            [x["signature"] for x in metadata["methodDefinitions"]]
        )
        for d in metadata["methodDefinitions"]:
            self.define_il_method(d)
            self._status.update_progress()

        # Constructed generic methods
        self._status.update_step(
            "Processing constructed generic methods",
            len(metadata["constructedGenericMethods"]),
        )
        self._backend.cache_function_types(
            [x["signature"] for x in metadata["constructedGenericMethods"]]
        )
        for d in metadata["constructedGenericMethods"]:
            self.define_il_method(d)
            self._status.update_progress()

        # Custom attributes generators
        self._status.update_step(
            "Processing custom attributes generators",
            len(metadata["customAttributesGenerators"]),
        )
        self._backend.cache_function_types(
            [x["signature"] for x in metadata["customAttributesGenerators"]]
        )
        for d in metadata["customAttributesGenerators"]:
            self.define_cpp_function(d)
            self._status.update_progress()

        # Method.Invoke thunks
        self._status.update_step(
            "Processing Method.Invoke thunks", len(metadata["methodInvokers"])
        )
        self._backend.cache_function_types(
            [x["signature"] for x in metadata["methodInvokers"]]
        )
        for d in metadata["methodInvokers"]:
            self.define_cpp_function(d)
            self._status.update_progress()

        # String literals for version >= 19
        if "virtualAddress" in metadata["stringLiterals"][0]:
            self._status.update_step(
                "Processing string literals (V19+)", len(metadata["stringLiterals"])
            )

            if self._backend.supports_fake_string_segment:
                total_string_length = 0
                for d in metadata["stringLiterals"]:
                    total_string_length += len(d["string"].encode("utf-8")) + 1

                aligned_length = total_string_length + (
                    4096 - (total_string_length % 4096)
                )
                segment_base = self._backend.create_fake_segment(
                    ".fake_strings", aligned_length
                )

                current_string_address = segment_base
                for d in metadata["stringLiterals"]:
                    # NOTE: This, for some reason, prevents IDA from inlining the constant strings
                    # on x64 only (!). As this is not strictly required, we just disable it in general.
                    # If this turns out to still be desired with the fake strings, we can disable this
                    # on x64 only.
                    # self.define_string(d)

                    ref_addr = self.parse_address(d)
                    written_string_length = self._backend.write_string(
                        current_string_address, d["string"]
                    )
                    self._backend.write_address(ref_addr, current_string_address)
                    self._backend.set_data_type(ref_addr, r"const char* const")

                    current_string_address += written_string_length
                    self._status.update_progress()
            else:
                for d in metadata["stringLiterals"]:
                    self.define_string(d)
                    self._status.update_progress()

        # String literals for version < 19
        else:
            self._status.update_step("Processing string literals (pre-V19)")
            litDecl = "enum StringLiteralIndex {\n"
            for d in metadata["stringLiterals"]:
                litDecl += "  " + d["name"] + ",\n"
            litDecl += "};\n"

            self._backend.import_c_typedef(litDecl)

        # Il2CppClass (TypeInfo) pointers
        self._status.update_step(
            "Processing Il2CppClass (TypeInfo) pointers",
            len(metadata["typeInfoPointers"]),
        )
        for d in metadata["typeInfoPointers"]:
            self.define_field_from_json(d)
            self._status.update_progress()

        # Il2CppType (TypeRef) pointers
        self._status.update_step(
            "Processing Il2CppType (TypeRef) pointers", len(metadata["typeRefPointers"])
        )
        for d in metadata["typeRefPointers"]:
            self.define_field(
                d["virtualAddress"], d["name"], r"struct Il2CppType *", d["dotNetType"]
            )
            self._status.update_progress()

        # MethodInfo pointers
        self._status.update_step(
            "Processing MethodInfo pointers", len(metadata["methodInfoPointers"])
        )
        for d in metadata["methodInfoPointers"]:
            self.define_il_method_info(d)
            self._status.update_progress()

        # FieldInfo pointers, add the contents as a comment
        self._status.update_step(
            "Processing FieldInfo pointers", len(metadata["fields"])
        )
        for d in metadata["fields"]:
            self.define_field_with_value(d)
            self._status.update_progress()

        # FieldRva pointers, add the contents as a comment
        self._status.update_step(
            "Processing FieldRva pointers", len(metadata["fieldRvas"])
        )
        for d in metadata["fieldRvas"]:
            self.define_field_with_value(d)
            self._status.update_progress()

        # IL2CPP type metadata
        self._status.update_step(
            "Processing IL2CPP type metadata", len(metadata["typeMetadata"])
        )
        for d in metadata["typeMetadata"]:
            self.define_field(d["virtualAddress"], d["name"], d["type"])

        # IL2CPP function metadata
        self._status.update_step(
            "Processing IL2CPP function metadata", len(metadata["functionMetadata"])
        )
        for d in metadata["functionMetadata"]:
            self.define_cpp_function(d)

        # IL2CPP array metadata
        self._status.update_step(
            "Processing IL2CPP array metadata", len(metadata["arrayMetadata"])
        )
        for d in metadata["arrayMetadata"]:
            self.define_array(d)

        # IL2CPP API functions
        self._status.update_step(
            "Processing IL2CPP API functions", len(metadata["apis"])
        )
        self._backend.cache_function_types([x["signature"] for x in metadata["apis"]])
        for d in metadata["apis"]:
            self.define_cpp_function(d)

    def process(self):
        self._status.initialize()

        try:
            start_time = datetime.now()

            self._status.update_step("Running script prologue")
            self._backend.on_start()

            metadata_path = os.path.join(
                self._backend.get_script_directory(), "./il2cpp.json"
            )
            with open(metadata_path, "r") as f:
                self._status.update_step("Loading JSON metadata")
                metadata = json.load(f)["addressMap"]
                self.process_metadata(metadata)

            self._status.update_step("Running script epilogue")
            self._backend.on_finish()

            self._status.update_step("Script execution complete.")

            end_time = datetime.now()
            print(f"Took: {end_time - start_time}")

        except RuntimeError:
            pass

        finally:
            self._status.shutdown()

# Ghidra-specific implementation
from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
from ghidra.app.util.cparser.C import CParserUtils
from ghidra.program.model.data import ArrayDataType
from ghidra.program.model.symbol import (
    SourceType,
    RefType,
    SymbolUtilities,
    Namespace,
    SymbolTable,
)
from ghidra.app.services import DataTypeManagerService
from ghidra.app.util.demangler import Demangler, DemangledException
from ghidra.app.util.demangler.gnu import (  # type: ignore
    GnuDemangler,
    GnuDemanglerOptions,
    GnuDemanglerFormat,
)
from ghidra.util.classfinder import ClassSearcher
from ghidra.util.exception import DuplicateNameException
from ghidra.program.model.address import Address
from java.lang import Long

try:
    from typing import TYPE_CHECKING, Union

    if TYPE_CHECKING:
        from ..shared_base import (
            BaseStatusHandler,
            BaseDisassemblerInterface,
            ScriptContext,
        )

        import sys

        from ghidra.ghidra_builtins import (
            currentProgram,
            toAddr,
            getSourceFile,
            getDataTypes,
            setAnalysisOption,
            getFunctionAt,
            createData,
            removeDataAt,
            createFunction,
            setEOLComment,
            setPlateComment,
            createLabel,
            monitor,
        )
except ImportError:
    pass


class GhidraDisassemblerInterface(BaseDisassemblerInterface):
    supports_fake_string_segment = False

    _demangler: Demangler
    _demangler_options: GnuDemanglerOptions

    _symbol_table: SymbolTable
    _cached_namespaces: dict[str, Namespace]

    def __init__(self):
        # Inspector always emits Itanium mangled symbols, but Ghidra does not
        # normally allow demangling them on Windows binaries. Because of this,
        # we need to manually grab the GNU demangler and use it instead of checking
        # all demanglers and canDemangle.

        # We also have to use the "deprecated" demangler binary, as our symbols
        # are quite long and sometimes run into the (scuffed) recursion-limit heuristic
        # causing them to fail on the newer demangler.

        self._demangler = ClassSearcher.getInstances(GnuDemangler)[0]
        self._demangler_options = GnuDemanglerOptions(GnuDemanglerFormat.AUTO, True)
        self._demangler_options.setApplySignature(False)
        self._demangler_options.setApplyCallingConvention(False)
        self._demangler_options.setDoDisassembly(False)
        self._demangler_options.setDemangleOnlyKnownPatterns(False)

        self._global_namespace = currentProgram.getGlobalNamespace()
        self._symbol_table = currentProgram.getSymbolTable()
        self._cached_namespaces = {}

    def _to_address(self, value: int) -> Address:
        return toAddr(Long(value))  # type: ignore

    def _demangle_symbol(self, symbol: str) -> str | None:
        ctx = self._demangler.createMangledContext(
            symbol,
            self._demangler_options,
            currentProgram,
            Address @ None,  # type: ignore
        )

        try:
            demangled = self._demangler.demangle(ctx)
            if demangled is None:
                return None

            return demangled.getOriginalDemangled()
        except DemangledException as e:
            if e.isInvalidMangledName():
                return None

            print(f"Error while demangling symbol '{symbol}': {e.getMessage()}")

        return None

    def get_script_directory(self) -> str:
        return getSourceFile().getParentFile().toString()  # type: ignore

    def on_start(self):
        self.xrefs = currentProgram.getReferenceManager()

        # Check that the user has parsed the C headers first
        if len(getDataTypes("Il2CppObject")) == 0:
            print(
                "STOP! You must import the generated C header file (./il2cpp.h) before running this script."
            )
            print(
                "See https://github.com/djkaty/Il2CppInspector/blob/master/README.md#adding-metadata-to-your-ghidra-workflow for instructions."
            )
            sys.exit()

        # Ghidra sets the image base for ELF to 0x100000 for some reason
        # https://github.com/NationalSecurityAgency/ghidra/issues/1020
        # Make sure that the base address is 0
        # Without this, Ghidra may not analyze the binary correctly and you will just waste your time
        # If 0 doesn't work for you, replace it with the base address from the output of the CLI or GUI
        if currentProgram.getExecutableFormat().endswith("(ELF)"):
            currentProgram.setImageBase(self._to_address(0), True)

        # Don't trigger decompiler
        setAnalysisOption(currentProgram, "Call Convention ID", "false")

    def on_finish(self):
        pass

    def define_function(self, address: int, end: Union[int, None] = None):
        addr = self._to_address(address)
        # Don't override existing functions
        fn = getFunctionAt(addr)
        if fn is None:
            # Create new function if none exists
            createFunction(addr, None)  # type: ignore

    def define_data_array(self, address: int, type: str, count: int):
        if type.startswith("struct "):
            type = type[7:]

        t = getDataTypes(type)[0]
        a = ArrayDataType(t, count, t.getLength())
        addr = self._to_address(address)
        removeDataAt(addr)
        createData(addr, a)

    def set_data_type(self, address: int, type: str):
        if type.startswith("struct "):
            type = type[7:]

        try:
            t = getDataTypes(type)[0]
            addr = self._to_address(address)
            removeDataAt(addr)
            createData(addr, t)
        except Exception:
            print("Failed to set type: %s" % type)

    def set_function_type(self, address: int, type: str):
        typeSig = CParserUtils.parseSignature(
            DataTypeManagerService @ None,  # type: ignore
            currentProgram,
            type,
        )
        ApplyFunctionSignatureCmd(
            self._to_address(address), typeSig, SourceType.USER_DEFINED, False, True
        ).applyTo(currentProgram, monitor)

    def set_data_comment(self, address: int, cmt: str):
        setEOLComment(self._to_address(address), cmt)

    def set_function_comment(self, address: int, cmt: str):
        setPlateComment(self._to_address(address), cmt)

    def set_data_name(self, address: int, name: str):
        addr = self._to_address(address)

        if not name.startswith("_ZN"):
            createLabel(addr, name, True)
            return

        label = self._demangle_symbol(name)
        if label is None:
            print(
                f"Failed to demangle name {name} at {address}, falling back to mangled"
            )
            label = name

        if len(label) > 2000:
            print(f"Name exceeds 2000 characters, skipping '{label}'")
            return

        createLabel(addr, SymbolUtilities.replaceInvalidChars(label, True), True)

    def set_function_name(self, address: int, name: str):
        return self.set_data_name(address, name)

    def add_cross_reference(self, from_address: int, to_address: int):
        self.xrefs.addMemoryReference(
            self._to_address(from_address),
            self._to_address(to_address),
            RefType.DATA,
            SourceType.USER_DEFINED,
            0,
        )

    def _get_or_create_namespace(self, group_str: str) -> Namespace:
        if group_str == "":
            return self._global_namespace

        if (
            cached_namespace := self._cached_namespaces.get(group_str, None)
        ) is not None:
            return cached_namespace

        current_ns = self._global_namespace

        for part in group_str.split("/"):
            if part == "":
                continue

            ns = self._symbol_table.getNamespace(part, current_ns)

            if ns is None:
                ns = self._symbol_table.createNameSpace(
                    current_ns, part, SourceType.USER_DEFINED
                )

            current_ns = ns

        self._cached_namespaces[group_str] = current_ns

        return current_ns

    def add_function_to_group(self, address: int, group: str):
        if group == "":
            return

        addr = self._to_address(address)
        target_ns = self._get_or_create_namespace(group)

        func = getFunctionAt(addr)
        if func is not None:
            func.setParentNamespace(target_ns)
        else:
            for x in self._symbol_table.getSymbolsAsIterator(addr):
                x.setNamespace(target_ns)

    def import_c_typedef(self, type_def: str):
        # Code declarations are not supported in Ghidra
        # This only affects string literals for metadata version < 19
        # TODO: Replace with creating a DataType for enums
        pass


class GhidraStatusHandler(BaseStatusHandler):
    pass


status = GhidraStatusHandler()
backend = GhidraDisassemblerInterface()
context = ScriptContext(backend, status)
context.process()
