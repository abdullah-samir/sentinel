# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# A script of the small program itself that may run after ours and also touches the options of the
# linker.
Import("env")
env.Append(LINKFLAGS=["-Wl,--print-memory-usage"])
