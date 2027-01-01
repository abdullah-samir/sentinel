# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""check.py against a world in small: a "framework" of a few functions, a "project" and an
"addition" of a few lines, compiled and linked with the board's real compiler in a second. In this
world every hole can be planted, and each point of the proof must notice its own. (try.py does the
same with whole programs, through PlatformIO, in many minutes.)

    pytest deploy/esp-guard/join/test/test_join.py    (skipped where the compiler is missing)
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

pytestmark = pytest.mark.skipif(not (TOOLS / "xtensa-esp32s3-elf-gcc").exists(),
                                reason="the board's compiler is not installed")

spec = importlib.util.spec_from_file_location("guard_check", JOIN / "check.py")
assert spec and spec.loader
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

SCRIPT = """
ENTRY(start)
SECTIONS {
  .iram0.text 0x40374000 : { *(.iram1 .iram1.*) }
  .flash.text 0x42000020 : { *(.literal .literal.* .text .text.*) }
  .flash.rodata 0x3c030020 : { *(.rodata .rodata.*) }
  .init_array 0x3c03f000 : { KEEP(*(.init_array .init_array.* .ctors .ctors.*)) }
  .dram0.data 0x3fc90000 : { *(.data .data.*) }
  .dram0.bss : { *(.bss .bss.* COMMON) }
}
"""
SYSTEM = "volatile int wire;\n" + "".join(
    f"__attribute__((noinline)) int {n}(int a) {{ wire = a + {i}; return wire; }}\n"
    for i, n in enumerate(SYSTEM_NAMES)
) + "int uart_driver_install(int a) { return a ? uart_driver_delete(a) : 0; }\n"
# what the look at each block hands it to
LIBRARY = "".join(f"__attribute__((noinline)) void {n}(void* a, unsigned b) {{ wire = b + {i}; }}\n"
                  for i, n in enumerate(check.HANDS_TO))
SYSTEM += LIBRARY
START = "void app_main(void); void start(void) { app_main(); }\n"
CORE = """
void setup(void); void loop(void);
void app_main(void) { setup(); for (;;) loop(); }
"""
# "quokka" marks everything that belongs to the project: it must never be on the screen.
PROJECT = "\n".join(f"int {n}(int);" for n in SYSTEM_NAMES) + """
int uart_driver_install(int);
int (*volatile quokka_kept)(int) = uart_tx_chars;
__attribute__((weak)) int quokka_helper(void) { return 1; }
int quokka_console(int a) { return uart_write_bytes(uart_read_bytes(a)); }
void setup(void) {
  uart_driver_install(1);
  esp_wifi_set_promiscuous_rx_cb(quokka_helper());
  quokka_kept(3);
}
void loop(void) { quokka_console(2); }
"""


INSIDE = '__attribute__((noinline, section(".iram1.guard")))'       # not in the flash


def addition(more: str = "", joint: str = "", frame: str = "", start: str = "",
             swallows: str = "", wave: str = "", fallen: str = "", look: str = "") -> str:
    """The addition in small. The texts are put in: before everything, into each joint, into the
    callback, into the start, into the note of a crash, into the look at each block; `swallows` is a
    joint that does not hand on what it gets."""
    text = "static volatile int seen;\n" + more + "\n" + "".join(
        f"__attribute__((weak)) void {n}(void*, unsigned);\n" for n in check.HANDS_TO)
    for name in SYSTEM_NAMES:
        real = "a" if name == swallows else f"__real_{name}(a)"
        # each in a place of its own: a joint that nobody uses is left out of the program
        where = INSIDE.replace("guard", "guard." + name) if f"__wrap_{name}" in check.GIVES_UP \
            else ""
        text += f"""
int __real_{name}(int);
{where} int __wrap_{name}(int a) {{ {joint} int r = {real}; seen = r; return r; }}
"""
    return text + f"""
__attribute__((noinline)) static int file_write(int a) {{ return __real_uart_write_bytes(a); }}
{INSIDE} static void on_frame(int a) {{ {frame} seen = seen + a; }}
{INSIDE} static void on_wave(int a) {{ {wave} seen = seen - a; }}
{INSIDE} static void fell(int a) {{ {fallen} seen = seen ^ a; }}
{INSIDE} static void before_it_is_taken(void* a, unsigned n) {{
  {look}
  if (n > 9) {{ wDev_ProcessRxSucData(a, n); return; }}
  esp_rom_delay_us(a, n);
  wDev_DiscardFrame(a, n);
}}
static void (*volatile looks)(void*, unsigned) = before_it_is_taken;
static void (*volatile hands[2])(int) = {{on_frame, on_wave}};
static void (*volatile falls)(int) = fell;
static int (*volatile table)(int) = file_write;
void __real_app_main(void);
void __wrap_app_main(void) {{
  {start}
  hands[0](1); hands[1](2); table(3); falls(4); looks(0, 5);
  __real_app_main();
}}
"""


class World:
    """One build folder: first the program as it is, then with the addition, then the question."""

    def __init__(self, root: Path) -> None:
        self.root, self.build = root, root / "project/build"
        self.library = root / "framework/libsystem.a"
        for folder in (self.build / "src", self.build / "guard", self.library.parent):
            folder.mkdir(parents=True)
        (root / "small.ld").write_text(SCRIPT)
        self.lto: list[str] = []            # the project's options for link time optimisation
        self.system, self.project, self.guard = SYSTEM, PROJECT, addition()
        self.known = {
            "packages": {"tools": "1"},
            "inside": {"uart_driver_delete": ["uart_driver_install"]},
            "used": {}, "registers": {},
            "around_the_line": ["UART0"],
            "around_the_radio": ["ppRegisterPromisRxCallback"]}

    def run(self, tool: str, *words: object) -> None:
        subprocess.run([str(TOOLS / f"xtensa-esp32s3-elf-{tool}"), *map(str, words)], check=True,
                       capture_output=True, text=True, cwd=self.root / "project")

    def compile(self, text: str, out: Path, *flags: str) -> Path:
        source = self.root / (out.name + (".S" if text.startswith("\n  .section") else ".c"))
        source.write_text(text)
        self.run("gcc", "-c", "-Os", "-mlongcalls", "-ffunction-sections", "-fdata-sections",
                 *flags, "-o", out, source)
        return out

    def archive(self, out: Path, *flags: str, **members: str) -> None:
        out.unlink(missing_ok=True)
        self.run("ar", "rcsD", out, *[self.compile(text, self.root / f"{name}.o", *flags)
                                      for name, text in members.items()])

    def link(self, *more: object) -> None:
        out = self.build / "firmware.elf"
        self.run("gcc", "-nostdlib", "-Wl,--gc-sections", "-Wl,--cref",
                 f"-Wl,-Map,{self.build}/firmware.map", "-T", self.root / "small.ld",
                 *(self.lto or ["-fno-lto"]), "-o", out, "build/src/main.o", "-Wl,--start-group",
                 self.build / "libFrameworkArduino.a", self.library, *more, "-Wl,--end-group")
        image = bytes(0xB0) + hashlib.sha256(out.read_bytes()).digest() + b"rest"
        (self.build / "firmware.bin").write_bytes(image)

    def fill(self) -> None:
        """The program as it is without the addition."""
        self.archive(self.library, system=self.system, start=START)
        self.compile(self.project, self.build / "src/main.o", *self.lto)
        self.archive(self.build / "libFrameworkArduino.a", *self.lto, core=CORE)
        self.link()
        self.known["libraries"] = {"libsystem.a": {"sha256": check.checksum(self.library),
                                                   "names": SYSTEM_NAMES}}

    def parts(self) -> int:
        return check.main(["parts", str(self.build), str(self.root / "before.json")])

    def plain(self) -> World:
        self.fill()
        assert self.parts() == 0
        return self

    def joined(self, *more: object, without: str = "") -> World:
        ours = self.compile(self.guard, self.build / "guard/guard.o", "-O2", "-fstack-usage",
                            "-fcallgraph-info=su")
        self.link(*[f"-Wl,--wrap={n}" for n in NAMES if n != without], ours, *more)
        (self.build / "guard/join.json").write_text(json.dumps(
            {"names": NAMES, "object": str(ours), "program": str(self.build / "firmware.elf"),
             "versions": {"tools": "1"}, "lto": False}))
        return self

    def ask(self) -> int:
        known = self.root / "known.json"
        known.write_text(json.dumps(self.known))
        return check.main(["prove", str(self.build), "--before", str(self.root / "before.json"),
                           "--private", str(self.root / "private.txt"), "--known", str(known)])

    def private(self) -> str:
        return (self.root / "private.txt").read_text("utf-8")


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def open_points(capsys: pytest.CaptureFixture[str]) -> str:
    """The open points on the screen. It never shows a name that belongs to the project."""
    screen = capsys.readouterr().out
    assert "quokka" not in screen and "main.o" not in screen
    return "\n".join(line for line in screen.splitlines() if line.startswith("  OPEN"))


def test_a_program_joined_rightly_is_proven(world, capsys):
    assert world.plain().joined().ask() == 0
    screen = capsys.readouterr().out
    assert "Every joint holds. This program may be written to the board." in screen
    assert "uart_tx_chars: used by 1 part of the program, always through us." in screen
    assert "5 of 20 joints are in use" in screen
    assert "No frame waits for the flash: 2 functions on its way" in screen
    assert "quokka" not in screen and "main.o" in world.private()
    for file in ("private.txt", "before.json"):
        assert (world.root / file).stat().st_mode & 0o777 == 0o600


def test_without_the_addition_nothing_is_proven(world, capsys):
    assert world.plain().ask() == 1
    assert "not in this program" in open_points(capsys)


# --- the joints ---

@pytest.mark.parametrize("name", ["app_main", "uart_write_bytes", "uart_read_bytes",
                                  "uart_tx_chars", "esp_wifi_set_promiscuous_rx_cb"])
def test_one_forgotten_joint_is_named(world, capsys, name):
    world.plain().joined(f"-Wl,--defsym=__real_{name}={name}", without=name)
    assert world.ask() == 1
    assert f"OPEN  {name}:" in open_points(capsys)


def test_a_call_inside_the_object_is_seen_by_the_code_alone(world, capsys):
    world.system += "int uart_other(int a) { return uart_read_bytes(a) + 1; }\n"
    world.project += "int uart_other(int); int quokka_more(int a) { return uart_other(a); }\n"
    world.project = "int quokka_more(int);" + world.project.replace("console(2)",
                                                                    "console(quokka_more(2))")
    assert world.plain().joined().ask() == 1
    said = open_points(capsys)
    assert "uart_read_bytes: the old program can still reach it without us" in said
    assert "(0 files, 1 place in the code)" in said
    assert "uart_other" in world.private() and "uart_other" not in said


def test_the_known_exception_counts_only_for_its_own_function(world, capsys):
    world.known["inside"] = {}
    assert world.plain().joined().ask() == 1
    assert "OPEN  uart_driver_delete:" in open_points(capsys)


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


@pytest.mark.parametrize("named", [True, False])
def test_a_call_that_the_disassembler_loses_is_found(world, capsys, named):
    """Filling bytes behind a jump make the disassembler lose its step: the call behind them is
    not shown. Found also when nothing says that this place is a function."""
    others = "".join(f"""
  .section .text.{n},"ax"
  .align 4
  .global {n}
{n}:
  entry a1, 32
  retw.n
""" for n in [*SYSTEM_NAMES, "uart_driver_install"])
    world.system = (LOST_STEP if named else LOST_STEP.replace("  .type", "  # .type")) + others
    world.project = "int uart_flush_input(int);" + world.project.replace("uart_driver_install(1)",
                                                                         "uart_flush_input(1)")
    world.plain().joined()
    shown = subprocess.run([str(TOOLS / "xtensa-esp32s3-elf-objdump"), "-d",
                            str(world.build / "firmware.elf")],
                           capture_output=True, text=True, check=True).stdout
    lost = shown[shown.index("<uart_flush_input>:"):].split("\n\n")[0]
    assert "call8" not in lost  # only that makes this test worth something
    assert world.ask() == 1
    assert "(0 files, 1 place in the code)" in open_points(capsys)


def test_a_joint_that_does_not_hand_on(world, capsys):
    """Ours takes the call and keeps it: the old program would lose a function."""
    world.guard = addition(swallows="uart_tx_chars")
    assert world.plain().joined().ask() == 1
    assert "uart_tx_chars: the look through the code does not find our own" in open_points(capsys)


def test_a_function_of_the_project_under_a_name_of_the_system(world, capsys):
    world.project += "int esp_wifi_deinit(int a) { return a; }\n"
    world.system = world.system.replace("int esp_wifi_deinit(", "int another_name(")
    assert world.plain().joined().ask() == 1
    assert "esp_wifi_deinit: the project brings its own function" in open_points(capsys)


@pytest.mark.parametrize("partition", ["none", "one", "1to1", "max", "balanced"])
def test_optimisation_across_files_is_refused(world, capsys, partition):
    """With it the linker may pass a joint by, and its own table says nothing."""
    world.lto = ["-flto", f"-flto-partition={partition}"]
    world.fill()
    assert world.parts() == 2
    assert "link time optimisation" in capsys.readouterr().out
    assert not (world.root / "before.json").exists()


def test_optimisation_that_comes_with_the_second_build(world, capsys):
    world.plain()
    world.lto = ["-flto"]
    world.fill()
    assert world.joined().ask() == 1
    assert "link time optimisation" in open_points(capsys)


def test_optimisation_in_the_options_alone_is_enough(world, capsys):
    note = world.plain().joined().build / "guard/join.json"
    note.write_text(note.read_text().replace('"lto": false', '"lto": true'))
    assert world.ask() == 1
    assert "link time optimisation" in open_points(capsys)


# --- our own object ---

@pytest.mark.parametrize("name", [
    "malloc", "printf", "vTaskDelete", "esp_wifi_80211_tx", "esp_wifi_set_channel", "_Znwj",
    "nvs_set_blob", "esp_partition_write", "esp_restart", "uart_flush", "uart_param_config",
    "esp_log_write"])
def test_our_part_must_not_ask_for_this(world, capsys, name):
    world.guard = addition(f"int {name}();", start=f"{name}(1);")
    world.plain()
    body = world.compile(f"int {name}(int a) {{ return a; }}", world.root / "extra.o")
    assert world.joined(body).ask() == 1
    assert f"must not use: {name}" in open_points(capsys)


@pytest.mark.parametrize("name", [
    "heap_caps_calloc", "esp_wifi_get_promiscuous", "esp_wifi_get_channel", "vTaskDelay", "memcpy",
    "xTaskGenericNotify", "uart_is_driver_installed", "esp_ota_get_state_partition",
    "uart_wait_tx_done", "uart_set_baudrate"])
def test_our_part_may_ask_for_this(name):
    assert not check.NEVER.fullmatch(name)


def test_a_joined_function_called_by_its_plain_name(world, capsys):
    world.guard = addition("int uart_tx_chars(int);", start="uart_tx_chars(1);")
    assert world.plain().joined().ask() == 1
    assert "plain name: uart_tx_chars" in open_points(capsys)


def test_a_name_that_both_sides_have(world, capsys):
    ours = "__attribute__((weak, noinline)) int quokka_helper(void) { return 2; }"
    world.guard = addition(ours, start="seen = quokka_helper();")
    assert world.plain().joined().ask() == 1
    assert "1 of our names also exist in the old program" in open_points(capsys)


def test_code_that_runs_before_the_program(world, capsys):
    world.guard = addition("__attribute__((constructor)) static void early(void) { seen = 7; }")
    assert world.plain().joined().ask() == 1
    assert "before the old program starts" in open_points(capsys)


FILL = "volatile char room[{0}]; for (int i = 0; i < {0}; i++) room[i] = a;"
DEEP = INSIDE + " static void deep(int a) { " + FILL.format(340) + " }"
AGAIN = INSIDE + """ static int again(int a) {
  volatile int b = a; return a ? again(a - 2) + b : 0; }"""


@pytest.mark.parametrize(("change", "said"), [
    ({"joint": FILL.format(100)}, "bytes of the old program's stack, 64 are allowed"),
    ({"frame": FILL.format(400)}, "on_frame needs"),
    ({"more": DEEP, "frame": "deep(a);"}, "on_frame needs"),
    ({"frame": "volatile char room[a]; room[0] = 1; a = room[a - 1];"}, "fixed size: on_frame"),
    ({"more": AGAIN, "frame": "again(a);"}, "calls itself"),
])
def test_too_much_stack(world, capsys, change, said):
    world.guard = addition(**change)
    assert world.plain().joined().ask() == 1
    assert said in open_points(capsys)


def test_a_callback_under_another_name_is_not_guessed(world, capsys):
    world.guard = addition().replace("on_wave", "on_other")
    assert world.plain().joined().ask() == 1
    assert "not known: on_wave" in open_points(capsys)


# --- no frame waits for the flash ---

HELPER = "static int helper(int a) { seen = a * 3; return seen; }"
FAR = "__attribute__((noinline)) " + HELPER
NEAR = INSIDE + " " + HELPER


def test_the_way_of_a_frame_may_have_helpers_in_the_internal_memory(world, capsys):
    world.guard = addition(NEAR, frame="a = helper(a);", wave="a = helper(a + 1);")
    assert world.plain().joined().ask() == 0
    assert "the flash: 3 functions on its way, all in the internal" in capsys.readouterr().out


@pytest.mark.parametrize(("change", "said"), [
    ({"more": FAR, "frame": "a = helper(a);"}, "on_frame goes to helper in the flash"),
    ({"more": FAR, "wave": "a = helper(a);"}, "on_wave goes to helper in the flash"),
    # one step further on
    ({"more": FAR + INSIDE + " static int between(int a) { return helper(a) + 1; }",
      "frame": "a = between(a);"}, "between goes to helper in the flash"),
    # only on a way that no usual frame takes
    ({"more": FAR, "frame": "if (a == 77) a = helper(a);"}, "on_frame goes to helper"),
    # not code but a table, as a switch or a text needs it
    ({"more": "static const int primes[] = {2, 3, 5, 7, 11, 13, 17, 19};",
      "frame": "a = primes[a & 7];"}, "in the flash"),
    # a goal that stands only in a register
    ({"more": "static int (*volatile hidden)(int);" + INSIDE
      + " static int between(int a) { return hidden(a) + 1; }", "frame": "a = between(a);"},
     "between calls something that cannot be seen"),
    ({"more": "static int (*volatile hidden)(int);", "wave": "a = hidden(a);"},
     "on_wave calls something that cannot be seen"),
    # beside the old program's own callback, which is the only one that may be called so
    ({"more": "static int (*volatile theirs)(int); static int (*volatile hidden)(int);",
      "frame": "if (theirs) theirs(a); a = hidden(a);"},
     "on_frame calls something that cannot be seen"),
    # the table is named by a variable only
    ({"more": "static const int primes[] = {2, 3, 5, 7, 11, 13, 17, 19};"
      "static const int *volatile some = primes;", "frame": "a = some[a & 7];"},
     "on_frame uses a variable that leads into the flash"),
])
def test_one_step_of_the_way_in_the_flash_is_found(world, capsys, change, said):
    world.guard = addition(**change)
    assert world.plain().joined().ask() == 1
    points = open_points(capsys)
    assert "A frame would have to wait for the flash" in points and said in points


def test_a_callback_in_the_flash_is_found(world, capsys):
    world.guard = addition().replace(INSIDE + " static void on_wave",
                                     "__attribute__((noinline)) static void on_wave")
    assert world.plain().joined().ask() == 1
    assert "on_wave lies in the flash" in open_points(capsys)


@pytest.mark.parametrize("guard", ids=["helper", "hidden", "fell", "joint", "none"], argvalues=[
    addition(FAR, fallen="a = helper(a);"),
    addition("static int (*volatile hidden)(int);", fallen="a = hidden(a);"),
    addition().replace(INSIDE + " static void fell", "__attribute__((noinline)) static void fell"),
    addition(start="seen = __wrap_panicHandler(1);").replace(".guard.panicHandler", "far"),
    addition().replace(" fell", " tumbled"),
])
def test_what_is_noted_at_a_crash_may_not_need_the_flash(world, capsys, guard):
    """The flash may be switched off when the system gives up."""
    world.guard = guard
    assert world.plain().joined().ask() == 1
    assert "when the system gives up would need the flash" in open_points(capsys)


@pytest.mark.parametrize(("guard", "said"), ids=["helper", "hidden", "flash", "none"], argvalues=[
    (addition(FAR, look="n = helper(n);"), "before_it_is_taken goes to helper in the flash"),
    (addition("static int (*volatile hidden)(int);", look="n = hidden(n);"), "before_it_is_taken"),
    (addition().replace(INSIDE + " static void before", "__attribute__((noinline)) static void before"),
     "before_it_is_taken lies in the flash"),
    (addition().replace("before_it_is_taken", "afterwards"), "before_it_is_taken"),
])
def test_the_look_at_every_block_waits_for_nobody(world, capsys, guard, said):
    world.guard = guard
    assert world.plain().joined().ask() == 1
    points = open_points(capsys)
    assert "What looks at every block would wait for the flash" in points and said in points


def test_without_the_library_that_was_read_nobody_looks_at_the_blocks(world, capsys):
    world.system = SYSTEM.replace(LIBRARY, "")
    assert world.plain().joined().ask() == 1
    assert "Nobody can look at the blocks" in open_points(capsys)


def test_a_library_that_comes_in_several_makes(world):
    world.plain().joined()
    held = world.known["libraries"]["libsystem.a"]
    held["sha256"] = ["0" * 64, held["sha256"]]
    assert world.ask() == 0
    held["sha256"] = ["0" * 64]
    assert world.ask() == 2


def test_nobody_may_wait_for_the_sensor_with_the_interrupts_off(world, capsys):
    """The system's own reading has no end when the sensor never answers."""
    world.system += "int temp_sensor_get_raw_value(int a) { return a; }\n"
    world.guard = addition("int temp_sensor_get_raw_value(int);",
                           start="seen = temp_sensor_get_raw_value(0);")
    world.project = ("int temp_sensor_get_raw_value(int);"
                     + world.project.replace("kept(3)", "kept(temp_sensor_get_raw_value(3))"))
    assert world.plain().joined().ask() == 1
    assert "temp_sensor_get_raw_value" in open_points(capsys)


def test_a_function_of_the_system_that_leads_into_the_flash(world, capsys):
    """Itself it lies in the internal memory, but what it calls does not."""
    world.system += INSIDE + " int ticks(int a) { return esp_wifi_set_csi(a) + 1; }\n"
    world.project = "int ticks(int);" + world.project.replace("kept(3)", "kept(ticks(3))")
    world.guard = addition("int ticks(int);", frame="a = ticks(a);")
    world.known["inside"]["esp_wifi_set_csi"] = ["ticks"]
    assert world.plain().joined().ask() == 1
    assert "something that is not ours goes to something that is not ours in the flash" \
        in open_points(capsys)
    assert "ticks goes to" in world.private() and "esp_wifi_set_csi" in world.private()


def test_the_old_callback_may_be_called_wherever_it_lies(world):
    world.guard = addition("static int (*volatile theirs)(int);", frame="if (theirs) theirs(a);")
    assert world.plain().joined().ask() == 0


def test_a_project_with_its_own_memcpy_in_the_flash(world, capsys):
    """The chip has one in itself, and only that one needs no look."""
    world.project = ("void *memcpy(void *to, const void *from, unsigned n) { char *t = to; "
                     "const volatile char *f = from; while (n--) *t++ = *f++; return to; }\n"
                     + world.project)
    world.guard = addition("void *memcpy(void *, const void *, unsigned); static int here, there;",
                           frame="memcpy(&here, &there, a);")
    assert world.plain().joined().ask() == 1
    assert "on_frame goes to something that is not ours in the flash" in open_points(capsys)


@pytest.mark.parametrize(("name", "answer"), [("brake", 0), ("breaks", 1)])
def test_the_rare_way_into_the_flash_has_one_name(world, capsys, name, answer):
    world.guard = addition(FAR.replace("helper", name), frame=f"if (a == 77) {name}(a);")
    assert world.plain().joined().ask() == answer


# --- what our part asks the system for ---

def test_the_words_of_the_chip_must_lie_in_the_chip(world, capsys):
    """The emulator's stand-in brings its own ones; no program for the board may."""
    world.known["registers"] = {"SENS": "0x60008800"}
    world.project = "int SENS = 5;" + world.project.replace("kept(3)", "kept(SENS)")
    assert world.plain().joined().ask() == 1
    assert "asks the system for: SENS" in open_points(capsys)


@pytest.mark.parametrize("whose", ["system", "project"])
def test_what_our_part_asks_for_is_what_was_examined(world, capsys, whose):
    body = "int warm(int a) { return a + 5; }\n"
    if whose == "system":
        world.system += body
    else:
        world.project += body
    world.project = "int warm(int);" + world.project.replace("kept(3)", "kept(warm(3))")
    world.guard = addition("int warm(int);", start="seen = warm(1);")
    world.plain()
    world.known["used"] = {"libsystem.a": {"sha256": ["0", check.checksum(world.library)],
                                           "names": ["warm"]}}
    assert world.joined().ask() == (0 if whose == "system" else 1)
    assert whose == "system" or "asks the system for: warm" in open_points(capsys)
    world.known["used"]["libsystem.a"]["sha256"] = ["0"]
    assert world.ask() == 2


# --- everything that is not ours ---

def test_a_new_part_that_takes_a_function_over(world, capsys):
    """Ours asks for something new, and the part that brings it also brings another body for a
    function of the project."""
    world.guard = addition("int only_ours(int);", start="only_ours(1);")
    world.plain()
    bodies = "int quokka_helper(void) { return 3; } int only_ours(int a) { return a; }"
    taking = world.compile(bodies, world.root / "taking.o")
    assert world.joined(taking).ask() == 1
    assert "missing or come from another file" in open_points(capsys)
    assert "quokka_helper" in world.private()


@pytest.mark.parametrize("what", ["changed", "new"])
def test_another_part_of_the_project_is_not_as_before(world, capsys, what):
    world.plain()
    if what == "changed":
        world.compile(world.project.replace("console(2)", "console(4)"), world.build / "src/main.o")
    else:
        world.compile("int quokka_new;", world.build / "src/new.o")
    assert world.joined().ask() == 1
    assert "1 part of the program changed" in open_points(capsys)
    assert ("src/main.o" if what == "changed" else "src/new.o") in world.private()


def test_too_much_fixed_memory(world, capsys):
    world.guard = addition("static volatile char room[12500];", start="room[seen] = room[12499];")
    assert world.plain().joined().ask() == 1
    assert "bytes of fixed memory, only 12544 are allowed" in open_points(capsys)


def test_the_file_for_the_board_is_another_program(world, capsys):
    image = world.plain().build / "firmware.bin"
    old = image.read_bytes()
    world.joined()
    image.write_bytes(old)
    assert world.ask() == 1
    assert "not made from the program" in open_points(capsys)


def test_a_way_to_the_line_past_us_is_told(world, capsys):
    world.system += "int UART0;\n"
    world.project = "extern int UART0;" + world.project.replace("kept(3)", "kept(3 + UART0)")
    assert world.plain().joined().ask() == 0
    screen = capsys.readouterr().out
    assert "Note: The old program also writes to the line" in screen and "quokka" not in screen


def test_a_way_to_the_radio_past_us_is_a_hole(world, capsys):
    world.system += "int ppRegisterPromisRxCallback(int a) { return a; }\n"
    world.project = "int ppRegisterPromisRxCallback(int);" + world.project.replace(
        "quokka_kept(3)", "quokka_kept(ppRegisterPromisRxCallback(3))")
    assert world.plain().joined().ask() == 1
    assert "goes to the radio in a way that our joints do not see" in open_points(capsys)


# --- what was not examined, what is broken ---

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


@pytest.mark.parametrize("broken", ["firmware.map", "firmware.elf", "guard/guard.ci",
                                    "guard/join.json"])
@pytest.mark.parametrize("how", ["gone", "empty", "half", "noise"])
def test_nothing_broken_is_ever_proven(world, capsys, broken, how):
    file = world.plain().joined().build / broken
    raw = file.read_bytes()
    if how == "gone":
        file.unlink()
    else:
        file.write_bytes({"empty": b"", "half": raw[:len(raw) // 2],
                          "noise": bytes(range(256)) * 20}[how])
    assert world.ask() in (1, 2)
    screen = capsys.readouterr().out
    assert "Do not write this program to the board." in screen and "quokka" not in screen


def test_a_folder_without_a_program(world, capsys):
    assert world.parts() == 2
    assert not (world.root / "before.json").exists()
    assert "no finished program" in capsys.readouterr().out
