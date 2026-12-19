"""Turn Androguard's analysis into a small, plain-Python code index.

Analyzers query :class:`CodeIndex` and never touch Androguard objects, which
keeps them independent and testable with synthetic data.

Argument recovery is a linear, intra-method register trace. It does not follow
branches or method boundaries and is NOT data-flow or taint analysis.
A call site proves that code references an API, not that it ever executes.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

# Common third-party / platform-support namespaces. Calls from these are real
# code in the APK but usually not written by the application developer.
LIBRARY_PREFIXES = (
    "android.", "androidx.", "com.google.", "com.android.", "kotlin.", "kotlinx.",
    "okhttp3.", "okio.", "retrofit2.", "com.squareup.", "org.apache.", "com.facebook.",
    "io.reactivex.", "com.bumptech.", "org.jetbrains.", "dagger.", "com.unity3d.",
)
MAX_CALL_SITES = 500_000
# Instructions whose first register is read or stored to, not overwritten.
NO_DESTINATION_OPCODES = ("if-", "return", "iput", "sput", "aput", "throw",
                          "monitor", "check-cast", "fill-array")
# Framework classes that inherit Context methods.
CONTEXT_SUBCLASSES = {
    "android.app.Activity", "android.app.Service", "android.app.Application", "android.app.IntentService",
    "android.app.ListActivity", "android.content.ContextWrapper", "android.view.ContextThemeWrapper",
}


def to_java_name(descriptor: str) -> str:
    """``Lcom/example/Foo;`` -> ``com.example.Foo``."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        descriptor = descriptor[1:-1]
    return descriptor.replace("/", ".")


@dataclass(frozen=True)
class CallSite:
    caller_class: str
    caller_method: str
    target_class: str
    target_method: str
    offset: int = 0
    args: tuple = ()  # recovered constants per argument register; None = unknown

    @property
    def location(self) -> str:
        return f"{self.caller_class}.{self.caller_method}@0x{self.offset:x}"

    @property
    def target(self) -> str:
        return f"{self.target_class}.{self.target_method}"

    @property
    def is_library(self) -> bool:
        return self.caller_class.startswith(LIBRARY_PREFIXES)

    def constants(self) -> list:
        return [a for a in self.args if a is not None]


@dataclass
class MethodRecord:
    class_name: str
    name: str
    opcodes: tuple = ()
    constants: tuple = ()

    @property
    def location(self) -> str:
        return f"{self.class_name}.{self.name}"


@dataclass
class ClassRecord:
    name: str
    superclass: str = ""
    methods: list[MethodRecord] = field(default_factory=list)

    @property
    def is_library(self) -> bool:
        return self.name.startswith(LIBRARY_PREFIXES)


def _framework_aliases(call: CallSite, classes: dict[str, ClassRecord]) -> set[str]:
    """Compiled code often names the app's own subclass for an inherited method.

    Walk up from the target class until the method is defined or the class is
    not part of the APK, so ``Main->getSharedPreferences`` also matches
    ``android.content.Context``.
    """
    owner, seen = call.target_class, set()
    while owner in classes and owner not in seen:
        seen.add(owner)
        record = classes[owner]
        if any(m.name == call.target_method for m in record.methods):
            return set()  # the app's own implementation
        owner = record.superclass
    aliases = {owner} if owner else set()
    if owner in CONTEXT_SUBCLASSES:
        aliases.add("android.content.Context")
    aliases.discard(call.target_class)
    return aliases


class CodeIndex:
    """Query interface over classes and method invocations."""

    def __init__(self, calls: Iterable[CallSite] = (), classes: Iterable[ClassRecord] = (),
                 truncated: bool = False) -> None:
        self.classes = list(classes)
        self.truncated = truncated
        self._by_target: dict[str, list[CallSite]] = defaultdict(list)
        by_name = {cls.name: cls for cls in self.classes}
        for call in calls:
            self._by_target[call.target_class].append(call)
            for alias in _framework_aliases(call, by_name):
                self._by_target[alias].append(call)

    def calls_to(self, class_name: str, method: str) -> list[CallSite]:
        """An empty method name or '*' matches every method on this class."""
        calls = self._by_target.get(class_name, [])
        if method in ("", "*"):
            return calls
        return [call for call in calls if call.target_method == method]

    def match(self, spec: str) -> list[CallSite]:
        class_name, _, method = spec.partition("->")
        return self.calls_to(class_name, method)


def trace_method(instructions) -> tuple[list[tuple[int, str, list]], list[str], list]:
    """Trace all calls, keeping only the first 200 opcodes and 64 constants per method.

    Returns ``(invocations, opcode_names, constants)`` where each invocation is
    ``(byte_offset, target_signature, argument_values)``.
    """
    registers: dict[int, object] = {}
    invocations, opcodes, constants = [], [], []
    offset = 0
    for instruction in instructions:
        name = instruction.get_name()
        if len(opcodes) < 200:
            opcodes.append(name)
        operands = instruction.get_operands() or []  # Some instructions return None.
        regs = [op[1] for op in operands if int(op[0]) == 0]  # Operand.REGISTER
        if name.startswith("const") and regs:
            if name.startswith("const-string") or name == "const-class":
                value = operands[-1][-1]
            else:
                literals = instruction.get_literals()
                value = literals[-1] if literals else None
            registers[regs[0]] = value
            if len(constants) < 64:
                constants.append(value)
        elif name.startswith("invoke") and operands:
            signature = str(operands[-1][-1])
            invocations.append((offset, signature, [registers.get(r) for r in regs]))
        elif name.startswith("sget") and regs:
            # Remember well-known static fields such as ALLOW_ALL_HOSTNAME_VERIFIER.
            registers[regs[0]] = str(operands[-1][-1])
        elif regs and not name.startswith(NO_DESTINATION_OPCODES):
            registers.pop(regs[0], None)  # destination register overwritten
        offset += instruction.get_length()
    return invocations, opcodes, constants


def parse_signature(signature: str) -> tuple[str, str]:
    """Split ``Lpkg/Cls;->name(args)ret`` into the class and method names."""
    owner, _, rest = signature.partition("->")
    method = rest.partition("(")[0]
    return to_java_name(owner.lstrip("[")), method


def build_code_index(analysis) -> CodeIndex:
    """Index all internal classes of an Androguard ``Analysis``."""
    calls: list[CallSite] = []
    classes: list[ClassRecord] = []
    truncated = False
    for class_analysis in analysis.get_internal_classes():
        record = ClassRecord(
            name=to_java_name(class_analysis.name),
            superclass=to_java_name(class_analysis.extends or ""),
        )
        for method_analysis in class_analysis.get_methods():
            if method_analysis.is_external():
                continue
            method = method_analysis.get_method()
            invocations, opcodes, constants = trace_method(method.get_instructions())
            method_name = method.get_name()
            record.methods.append(MethodRecord(
                record.name, method_name, tuple(opcodes), tuple(constants)))
            for offset, signature, args in invocations:
                if len(calls) >= MAX_CALL_SITES:
                    truncated = True
                    break
                target_class, target_method = parse_signature(signature)
                calls.append(CallSite(record.name, method_name, target_class,
                                      target_method, offset, tuple(args)))
        classes.append(record)
    return CodeIndex(calls, classes, truncated)
