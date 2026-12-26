# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Joins the addition to a PlatformIO project from outside: no file of the project is changed.

    PLATFORMIO_EXTRA_SCRIPTS=post:/.../esp-guard/join/join.py \\
        pio run -e NAME -t buildprog --disable-auto-clean

PlatformIO runs this file after the project's own settings are known. It does three things:
  1. it compiles ../src/guard.cpp with the flags of the framework alone. No flag of the project
     reaches our file, and none of ours reaches a file of the project;
  2. it gives the linker the option --wrap for each name in names.txt, and our object as the last
     of all parts, so that a name both sides have is always taken from the project;
  3. it writes guard/join.json into the build folder: check.py reads it.
Whether the joints really hold is not decided here but by check.py, from the finished program.
"""
import json
import os
import re
import shlex

Import("env")  # noqa: F821  (PlatformIO gives us this function and the name env)

# SCons does not set __file__, but every function knows the file it came from.
HERE = os.path.dirname(os.path.abspath((lambda: 0).__code__.co_filename))
SOURCES = os.path.join(os.path.dirname(HERE), "src")
FRAMEWORK = "framework-arduinoespressif32"
LIBRARIES = "framework-arduinoespressif32-esp32s3-libs"
TOOLCHAIN = "toolchain-xtensa-esp-elf"
# Small rather than quick (-Os): what every frame runs through lies in the scarce internal memory.
OWN_FLAGS = ["-Os", "-std=gnu++17", "-fno-exceptions", "-fno-rtti",
             "-fstack-usage", "-fcallgraph-info=su", "-Wall", "-Wextra", "-Werror"]


def own_flags(env, libraries):
    """Every flag for our own file: what the framework's makers gave their own files, then ours."""
    def flags(name):
        with open(os.path.join(libraries, "flags", name), encoding="utf-8") as file:
            return shlex.split(file.read())

    # "-Wno-error=..." would let warnings in our own file pass.
    theirs = [f for f in flags("cpp_flags") if not f.startswith("-Wno-error")]
    settings = os.path.join(libraries, env.subst("${__get_board_memory_type(__env__)}"), "include")
    return (theirs + flags("defines")
            + ["-iprefix", os.path.join(libraries, "include") + os.sep,
               "@" + os.path.join(libraries, "flags", "includes"), "-I" + settings] + OWN_FLAGS)


def compiled(env, folder, libraries, tools):
    """Our object, made anew whenever one of our sources or a flag changed."""
    flags = os.path.join(folder, "flags")  # in a file, because a shell would eat the quotes
    with open(flags, "w", encoding="utf-8") as file:
        file.write("\n".join(shlex.quote(f) for f in own_flags(env, libraries)) + "\n")
    compiler = os.path.join(tools, "xtensa-esp32s3-elf-g++")
    part = env.Command(
        os.path.join(folder, "guard.o"), os.path.join(SOURCES, "guard.cpp"),
        env.VerboseAction([[compiler, "-c", "-o", "$TARGET", "@" + flags, "$SOURCE"]],
                          "Compiling the addition"))
    headers = [os.path.join(SOURCES, f) for f in sorted(os.listdir(SOURCES)) if f.endswith(".h")]
    env.Depends(part, [flags, *headers])
    return part[0]


def join(env):
    if env.BoardConfig().get("build.mcu", "") != "esp32s3" \
            or env.subst("$PIOFRAMEWORK") != "arduino":
        print("The addition fits only an ESP32-S3 with the Arduino framework.")
        env.Exit(1)
    platform = env.PioPlatform()
    with open(os.path.join(HERE, "names.txt"), encoding="utf-8") as file:
        names = file.read().split()
    folder = os.path.join(env.subst("$BUILD_DIR"), "guard")
    os.makedirs(folder, exist_ok=True)
    part = compiled(env, folder, platform.get_package_dir(LIBRARIES),
                    os.path.join(platform.get_package_dir(TOOLCHAIN), "bin"))
    env.Append(LINKFLAGS=["-Wl,--wrap=" + name for name in names], LIBS=[part])
    env.Depends(env["PIOMAINPROG"], part)

    options = env.subst("$CCFLAGS $CFLAGS $CXXFLAGS $LINKFLAGS $SRC_BUILD_FLAGS")
    with open(os.path.join(folder, "join.json"), "w", encoding="utf-8") as file:
        json.dump({"names": names,
                   "object": part.get_abspath(),
                   "program": env["PIOMAINPROG"][0].get_abspath(),
                   "versions": {n: platform.get_package_version(n)
                                for n in (FRAMEWORK, LIBRARIES, TOOLCHAIN)},
                   "lto": re.search(r"(^|\s)-flto\b", options) is not None}, file, indent=1)


# A project that hands on its own extra_scripts from one section to another loads us twice.
if not env.get("GUARD_JOINED"):  # noqa: F821
    env["GUARD_JOINED"] = True  # noqa: F821
    join(env)  # noqa: F821
