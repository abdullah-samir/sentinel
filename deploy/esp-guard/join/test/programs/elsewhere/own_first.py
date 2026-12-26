# Sentinel — © 2026 Abdullah Samir. All rights reserved.
# A script of the small program itself.
Import("env")
env.Append(LINKFLAGS=["-Wl,--wrap=esp_random"])
