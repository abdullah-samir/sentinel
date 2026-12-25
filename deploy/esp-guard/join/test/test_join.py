# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""check.py against a world in small: a "framework" of a few functions, a "project" and an "addition" of a few
lines, compiled and linked with the board's real compiler in a second. In this world every hole can be planted:
each point of the proof must notice its own. (try.py does the same with whole programs, in many minutes.)

    pytest deploy/esp-guard/join/test/test_join.py      skipped where the board's compiler is missing
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

JOIN = Path(__file__).resolve().parent.parent
TOOLS = Path.home() / ".platformio/packages/toolchain-xtensa-esp-elf/bin"
NAMES = (JOIN / "names.txt").read_text("utf-8").split()
SYSTEM_NAMES = [n for n in NAMES if n != "app_main"]

pytestmark = pytest.mark.skipif(not (TOOLS / "xtensa-esp32s3-elf-gcc").exists(), reason="the board's compiler is not installed")

spec = importlib.util.spec_from_file_location("guard_check", JOIN / "check.py")
assert spec and spec.loader
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

SCRIPT = """
ENTRY(start)
SECTIONS {
  .flash.text 0x42000020 : { *(.literal .literal.* .text .text.*) }
  .flash.rodata 0x3c030020 : { *(.rodata .rodata.*) }
  .init_array 0x3c03f000 : { KEEP(*(.init_array .init_array.* .ctors .ctors.*)) }
  .dram0.data 0x3fc90000 : { *(.data .data.*) }
  .dram0.bss : { *(.bss .bss.* COMMON) }
}
"""
SYSTEM = "volatile int wire;\n" + "".join(
    f"__attribute__((noinline)) int {n}(int a) {{ wire = a + {i}; return wire; }}\n" for i, n in enumerate(SYSTEM_NAMES)
) + """
int uart_driver_install(int a) { return a ? uart_driver_delete(a) : 0; }
"""
START = "void app_main(void); void start(void) { app_main(); }\n"
CORE = "void setup(void); void loop(void); void app_main(void) { setup(); for (;;) loop(); }\n"
# "quokka" marks everything that belongs to the project: it must never be on the screen.
PROJECT = "\n".join(f"int {n}(int);" for n in SYSTEM_NAMES) + """
int uart_driver_install(int);
int (*volatile quokka_kept)(int) = uart_tx_chars;
__attribute__((weak)) int quokka_helper(void) { return 1; }
int quokka_console(int a) { return uart_write_bytes(uart_read_bytes(a)); }
void setup(void) { uart_driver_install(1); esp_wifi_set_promiscuous_rx_cb(quokka_helper()); quokka_kept(3); }
void loop(void) { quokka_console(2); }
"""


def addition(more: str = "", joint: str = "", frame: str = "", skip: str = "") -> str:
    """The addition in small: a stand-in for each name, the two callbacks, the write of the file table."""
    text = "static volatile int seen;\n" + more + "\n"
    for name in NAMES:
        kind = ("void", "void", "", "") if name == "app_main" else ("int", "int a", "int r = ", "a")
        text += f"{kind[0]} __real_{name}({kind[1]});\n"
        if name == skip:
            text += f"int __wrap_{name}(int a) {{ return a; }}\n"
        elif name != "app_main":
            text += f"int __wrap_{name}(int a) {{ {joint} int r = __real_{name}(a); seen = r; return r; }}\n"
    return text + f"""
__attribute__((noinline)) static int file_write(int a) {{ return __real_uart_write_bytes(a); }}
__attribute__((noinline)) static void on_frame(int a) {{ {frame} seen = seen + a; }}
__attribute__((noinline)) static void on_wave(int a) {{ seen = seen - a; }}
static void (*volatile hands[2])(int) = {{on_frame, on_wave}};
static int (*volatile table)(int) = file_write;
void __wrap_app_main(void) {{ hands[0](1); hands[1](2); table(3); __real_app_main(); }}
"""


class World:
    """One build folder: first the program as it is, then with the addition, then the question to check.py."""

    def __init__(self, root: Path) -> None:
        self.root, self.build = root, root / "project/build"
        self.library = root / "framework/libsystem.a"
        for folder in (self.build / "src", self.build / "guard", self.library.parent):
            folder.mkdir(parents=True)
        (root / "small.ld").write_text(SCRIPT)
        self.flags: list[str] = []
        self.link_flags: list[str] = ["-fno-lto"]
        self.system, self.project, self.guard = SYSTEM, PROJECT, addition()
        self.assembler = ""
        self.known = {"packages": {"tools": "1"}, "inside": {"uart_driver_delete": ["uart_driver_install"]},
                      "around_the_line": ["UART0"], "around_the_radio": ["ppRegisterPromisRxCallback"]}

    def run(self, tool: str, *words: object) -> None:
        subprocess.run([str(TOOLS / f"xtensa-esp32s3-elf-{tool}"), *map(str, words)], check=True, capture_output=True, text=True,
                       cwd=self.root / "project")

    def compile(self, text: str, out: Path, *flags: str) -> Path:
        source = self.root / (out.name + (".S" if text.startswith("#asm") else ".c"))
        source.write_text(text.removeprefix("#asm"))
        self.run("gcc", "-c", "-Os", "-mlongcalls", "-ffunction-sections", "-fdata-sections", *flags, "-o", out, source)
        return out

    def archive(self, out: Path, **members: str) -> None:
        out.unlink(missing_ok=True)
        flags = self.flags if out.is_relative_to(self.build) else []
        self.run("ar", "rcsD", out, *[self.compile(text, self.root / f"{name}.o", *flags) for name, text in members.items()])

    def link(self, *more: object, script: str = "small.ld") -> Path:
        out = self.build / "firmware.elf"
        self.run("gcc", "-nostdlib", "-Wl,--gc-sections", "-Wl,--cref", f"-Wl,-Map,{self.build}/firmware.map", "-T", self.root / script,
                 *self.link_flags, "-o", out, "build/src/main.o", "-Wl,--start-group", self.build / "libFrameworkArduino.a", self.library,
                 *more, "-Wl,--end-group")
        (self.build / "firmware.bin").write_bytes(bytes(0xB0) + hashlib.sha256(out.read_bytes()).digest() + b"rest")
        return out

    def plain(self) -> World:
        members = {"system": self.system, "start": START}
        if self.assembler:
            members["system"] = "#asm" + self.assembler
        self.archive(self.library, **members)
        self.compile(self.project, self.build / "src/main.o", *self.flags)
        self.archive(self.build / "libFrameworkArduino.a", core=CORE)
        self.link()
        self.known["libraries"] = {"libsystem.a": {"sha256": check.checksum(self.library), "names": SYSTEM_NAMES}}
        assert check.main(["parts", str(self.build), str(self.root / "before.json")]) == 0
        return self

    def joined(self, wraps: list[str] | None = None, *more: object) -> World:
        ours = self.compile(self.guard, self.build / "guard/guard.o", "-O2", "-fstack-usage", "-fcallgraph-info=su")
        self.link(*[f"-Wl,--wrap={n}" for n in (NAMES if wraps is None else wraps)], ours, *more)
        (self.build / "guard/join.json").write_text(json.dumps(
            {"names": NAMES, "object": str(ours), "program": str(self.build / "firmware.elf"), "tools": str(TOOLS),
             "versions": {"tools": "1"}, "lto": False}))
        return self

    def ask(self) -> int:
        (self.root / "known.json").write_text(json.dumps(self.known))
        return check.main(["prove", str(self.build), "--before", str(self.root / "before.json"),
                           "--private", str(self.root / "private.txt"), "--known", str(self.root / "known.json")])

    def private(self) -> str:
        return (self.root / "private.txt").read_text("utf-8")


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def open_points(capsys: pytest.CaptureFixture[str]) -> str:
    """The open points on the screen. The screen never shows a name that belongs to the project."""
    screen = capsys.readouterr().out
    assert "quokka" not in screen and "main.o" not in screen
    return "\n".join(line for line in screen.splitlines() if line.startswith("  OPEN"))


def test_a_program_joined_rightly_is_proven(world, capsys):
    assert world.plain().joined().ask() == 0
    screen = capsys.readouterr().out
    assert "Every joint holds. This program may be written to the board." in screen
    assert "uart_tx_chars: used by 1 part of the program, always through us." in screen
    assert "7 of 17 joints are in use" in screen
    assert "quokka" not in screen and "main.o" in world.private()
    assert (world.root / "private.txt").stat().st_mode & 0o777 == 0o600
    assert (world.root / "before.json").stat().st_mode & 0o777 == 0o600


def test_without_the_addition_nothing_is_proven(world, capsys):
    assert world.plain().ask() == 1
    assert "not in this program" in open_points(capsys)


@pytest.mark.parametrize("name", ["app_main", "uart_write_bytes", "uart_read_bytes", "uart_tx_chars",
                                  "uart_driver_delete", "esp_wifi_set_promiscuous_rx_cb"])
def test_one_forgotten_joint_is_named(world, capsys, name):
    world.plain().joined([n for n in NAMES if n != name], "-Wl,--defsym=__real_" + name + "=" + name)
    if name == "uart_driver_delete":  # only the framework's own, examined call remains: nobody passes us by
        assert world.ask() == 0
        return
    assert world.ask() == 1
    assert f"OPEN  {name}:" in open_points(capsys)


def test_a_call_inside_the_object_is_seen_by_the_code_alone(world, capsys):
    world.system += "int uart_other(int a) { return uart_read_bytes(a) + 1; }\n"
    world.project += "int uart_other(int); int quokka_more(int a) { return uart_other(a); }\n"
    world.project = world.project.replace("quokka_console(2);", "quokka_console(quokka_more(2));")
    assert world.plain().joined().ask() == 1
    said = open_points(capsys)
    assert "uart_read_bytes: the old program can still reach it without us (0 files, 1 place in the code)" in said
    assert "uart_other" in world.private() and "uart_other" not in said


def test_the_known_exception_counts_only_for_its_own_function(world, capsys):
    world.known["inside"] = {}
    assert world.plain().joined().ask() == 1
    assert "uart_driver_delete" in open_points(capsys)


LOST_STEP = """
  .section .text.uart_flush_input,"ax"
  .align 4
  .global uart_flush_input
  .type uart_flush_input, @function
uart_flush_input:
  .begin no-transform
  entry a1, 32
  beqz.n a2, 1f
  j 2f
  .byte 0, 0
1:
  call8 uart_read_bytes
2:
  retw.n
  .end no-transform
"""


def test_a_call_that_the_disassembler_loses_is_found(world, capsys):
    """Filling bytes behind a jump make the disassembler lose its step: it does not show the call behind them."""
    bodies = "".join(f"""
  .section .text.{n},"ax"
  .align 4
  .global {n}
{n}:
  entry a1, 32
  retw.n
""" for n in [*SYSTEM_NAMES, "uart_driver_install"])
    world.assembler = LOST_STEP + bodies
    world.project = world.project.replace("uart_driver_install(1);", "extern int uart_flush_input(int); uart_flush_input(1);")
    world.plain().joined()
    shown = subprocess.run([str(TOOLS / "xtensa-esp32s3-elf-objdump"), "-d", str(world.build / "firmware.elf")],
                           capture_output=True, text=True, check=True).stdout
    lost = shown[shown.index("<uart_flush_input>:"):].split("\n\n")[0]
    assert "call8" not in lost  # this is what makes the test worth something
    assert world.ask() == 1
    assert "uart_read_bytes: the old program can still reach it without us (0 files, 1 place " in open_points(capsys)


def test_a_joint_that_does_not_hand_on(world, capsys):
    """Ours takes the call and never passes it to the system: the old program would lose a function."""
    world.guard = addition(skip="uart_tx_chars")
    assert world.plain().joined().ask() == 1
    assert "uart_tx_chars: the look through the code does not find our own call" in open_points(capsys)


def test_optimisation_across_files_is_refused(world, capsys):
    world.flags, world.link_flags = ["-flto"], ["-flto"]
    assert world.plain().joined().ask() == 1
    assert "link time optimisation" in open_points(capsys)


@pytest.mark.parametrize("partition", ["none", "one", "max"])
def test_optimisation_leaves_a_trace_in_every_form(world, partition):
    world.flags, world.link_flags = ["-flto"], ["-flto", f"-flto-partition={partition}"]
    world.plain()
    assert check.LinkMap(world.build / "firmware.map").lto


@pytest.mark.parametrize("name", ["malloc", "printf", "vTaskDelete", "esp_wifi_80211_tx", "esp_wifi_set_channel", "nvs_set_blob",
                                  "esp_partition_write", "esp_restart", "uart_flush", "_Znwj", "esp_log_write"])
def test_our_part_must_not_ask_for_this(world, capsys, name):
    world.guard = addition(f"int {name}();").replace("hands[0](1);", f"hands[0]({name}(1));")
    world.plain()
    world.joined(None, world.compile(f"int {name}(int a) {{ return a; }}", world.root / "extra.o"))
    assert world.ask() == 1
    assert f"must not use: {name}" in open_points(capsys)


@pytest.mark.parametrize("name", ["heap_caps_calloc", "esp_wifi_get_promiscuous", "esp_wifi_get_channel", "vTaskDelay",
                                  "xTaskNotifyGive", "uart_is_driver_installed", "esp_ota_get_state_partition", "memcpy"])
def test_our_part_may_ask_for_this(name):
    assert not check.NEVER.fullmatch(name)


def test_a_joined_function_called_by_its_plain_name(world, capsys):
    world.guard = addition("int uart_tx_chars(int);").replace("hands[0](1);", "hands[0](uart_tx_chars(1));")
    assert world.plain().joined().ask() == 1
    assert "plain name: uart_tx_chars" in open_points(capsys)


def test_a_name_that_both_sides_have(world, capsys):
    world.guard = addition("__attribute__((weak, noinline)) int quokka_helper(void) { return 2; }").replace(
        "hands[0](1);", "hands[0](quokka_helper());")
    assert world.plain().joined().ask() == 1
    assert "1 of our names also exist in the old program" in open_points(capsys)


def test_a_new_part_that_takes_a_function_over(world, capsys):
    """Ours asks for something new, and the part that brings it also brings another body for a function of the project."""
    world.guard = addition("int only_ours(int);").replace("hands[0](1);", "hands[0](only_ours(1));")
    world.plain()
    taking = world.compile("int quokka_helper(void) { return 3; } int only_ours(int a) { return a; }", world.root / "taking.o")
    assert world.joined(None, taking).ask() == 1
    assert "missing or come from another file" in open_points(capsys)
    assert "quokka_helper" in world.private()


def test_code_that_runs_before_the_program(world, capsys):
    world.guard = addition("__attribute__((constructor)) static void early(void) { seen = 7; }")
    assert world.plain().joined().ask() == 1
    assert "before the old program starts" in open_points(capsys)


FILL = "volatile char room[{0}]; for (int i = 0; i < {0}; i++) room[i] = a;"


@pytest.mark.parametrize(("change", "words"), [
    ({"joint": FILL.format(100)}, "bytes of the old program's stack, 64 are allowed"),
    ({"frame": FILL.format(400)}, "on_frame needs"),
    ({"frame": "deep(a);", "more": "__attribute__((noinline)) static void deep(int a) { " + FILL.format(340) + " }"}, "on_frame needs"),
    ({"frame": "volatile char room[a]; room[0] = 1; seen = room[a - 1];"}, "no fixed size: on_frame"),
    ({"frame": "again(a);", "more": "__attribute__((noinline)) static int again(int a) { return a ? again(a - 2) * a + 1 : 0; }"}, "calls itself"),
])
def test_too_much_stack(world, capsys, change, words):
    world.guard = addition(**change)
    assert world.plain().joined().ask() == 1
    assert words in open_points(capsys)


def test_a_callback_under_another_name_is_not_guessed(world, capsys):
    world.guard = addition().replace("on_wave", "on_other")
    assert world.plain().joined().ask() == 1
    assert "not known: on_wave" in open_points(capsys)


def test_a_part_of_the_project_changed(world, capsys):
    world.plain()
    world.compile(PROJECT.replace("quokka_console(2)", "quokka_console(4)"), world.build / "src/main.o")
    assert world.joined().ask() == 1
    assert "1 parts of the program are not as before" in open_points(capsys)
    assert "src/main.o" in world.private()


def test_a_second_new_part(world, capsys):
    world.plain()
    world.compile("int quokka_new;", world.build / "src/new.o")
    assert world.joined().ask() == 1
    assert "1 parts of the program are not as before" in open_points(capsys)


def test_too_much_fixed_memory(world, capsys):
    world.guard = addition("static char room[6000];").replace("hands[0](1);", "for (int i = 0; i < 6000; i++) room[i] = 1; hands[0](room[seen]);")
    assert world.plain().joined().ask() == 1
    assert "bytes of fixed memory, only 5632 are allowed" in open_points(capsys)


def test_the_file_for_the_board_is_another_program(world, capsys):
    world.plain()
    old = (world.build / "firmware.bin").read_bytes()
    world.joined()
    (world.build / "firmware.bin").write_bytes(old)
    assert world.ask() == 1
    assert "not made from the program" in open_points(capsys)


def test_a_way_around_the_joints(world, capsys):
    world.system += "int ppRegisterPromisRxCallback(int a) { return a; } int UART0;\n"
    world.project = world.project.replace("quokka_kept(3);", "extern int ppRegisterPromisRxCallback(int), UART0; quokka_kept(3 + UART0);")
    assert world.plain().joined().ask() == 0
    assert "Note: The old program also writes to the line" in capsys.readouterr().out
    world.project = world.project.replace("quokka_kept(3 + UART0);", "ppRegisterPromisRxCallback(1); quokka_kept(3);")
    assert world.plain().joined().ask() == 1
    assert "goes to the radio in a way that our joints do not see" in open_points(capsys)


@pytest.mark.parametrize("other", ["package", "library", "names"])
def test_another_version_of_the_tools_was_not_examined(world, capsys, other):
    world.plain().joined()
    if other == "package":
        world.known["packages"] = {"tools": "2"}
    elif other == "library":
        world.known["libraries"]["libsystem.a"]["sha256"] = "0" * 64
    else:
        world.known["libraries"]["libsystem.a"]["names"] = SYSTEM_NAMES[1:]
    assert world.ask() == 2
    assert "Could not look: " in capsys.readouterr().out


@pytest.mark.parametrize("broken", ["firmware.map", "firmware.elf", "guard/guard.ci", "guard/join.json"])
@pytest.mark.parametrize("how", ["gone", "empty", "half", "noise"])
def test_nothing_broken_is_ever_proven(world, capsys, broken, how):
    world.plain().joined()
    file = world.build / broken
    raw = file.read_bytes()
    if how == "gone":
        file.unlink()
    else:
        file.write_bytes({"empty": b"", "half": raw[:len(raw) // 2], "noise": bytes(range(256)) * 20}[how])
    assert world.ask() in (1, 2)
    screen = capsys.readouterr().out
    assert "do not write" in screen.lower() and "quokka" not in screen


def test_parts_of_a_folder_without_a_program(world, capsys):
    assert check.main(["parts", str(world.build), str(world.root / "before.json")]) == 2
    assert not (world.root / "before.json").exists()
    assert "no finished program" in capsys.readouterr().out
