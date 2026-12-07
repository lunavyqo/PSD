# Requirements

psd is built for Windows, Linux, and macOS. Each system has an x86-64 build and an ARM64 build.

The x86-64 build is the 64-bit Intel and AMD executable. The ARM64 build is the 64-bit ARM executable, including Apple silicon.

A release contains these files:

- `psd-windows-x64.exe`
- `psd-windows-arm64.exe`
- `psd-linux-x64`
- `psd-linux-arm64`
- `psd-macos-x64`
- `psd-macos-arm64`

`psd exe check` assembles the disassembly and compares those bytes to the executable. psd does not include the assembler.

Install the Debian or Ubuntu package `binutils-mipsel-linux-gnu`. It provides `mipsel-linux-gnu-as`, `mipsel-linux-gnu-ld`, and `mipsel-linux-gnu-objcopy`.

Set `MIPSEL_PREFIX` to the `usr` directory from that package. On Linux that directory is `/usr`. On Windows, psd runs these Linux programs through WSL. If `MIPSEL_PREFIX` is not set, it looks in `%TEMP%\mipsel-tools\usr`.
