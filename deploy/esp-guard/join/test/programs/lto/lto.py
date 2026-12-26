# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# The last word about -flto counts for the linker, so this one wins over the framework's -fno-lto.
Import("env")
env.Append(LINKFLAGS=["-flto"])
