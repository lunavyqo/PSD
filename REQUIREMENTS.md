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

`psd exe delink` splits a PS-X EXE, or a raw overlay, into relocatable little-endian MIPS ELF objects. It reads `delinks.txt`, `symbols.txt`, and `relocs.txt`. Bytes no source file claims are written as `_psd_gap` objects. `mipsel-linux-gnu-ld` can link those objects back to the load image.

A JSON file passed with `-c` can list several modules. Paths in that file are relative to the JSON file. `-o` overrides the JSON `output` directory. The executable form and `-c` are separate; passing both is an error.

Each module needs `name`, `object` (the PS-X EXE or raw image), `delinks`, `symbols`, and `relocs`. A raw image sets `base` to its load address, and `gp` when an instruction uses gp. Relocation kinds are `jump`, `branch`, `hi`, `lo`, `gprel`, and `word`.
