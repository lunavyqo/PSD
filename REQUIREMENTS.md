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

`psd exe disasm` writes a MIPS listing. It does not target one assembler. `psd exe check -a` assembles that listing and compares the bytes to the executable. The tools are named by `psd.json` in the same directory as the psd executable. `toolchain` is `psyq`, `psyq40`, or `gnu`. `psyq` is the directory of the DOS `ASPSX.EXE` and `PSYLINK.EXE`, and `dosbox` is the DOS emulator that runs them. `psyq40` is the directory of PsyQ 4.0 or later, whose `ASPSX.EXE` and `PSYLINK.EXE` are Windows programs. `gnu` is the `usr` directory of `binutils-mipsel-linux-gnu`, whose `bin` directory contains `mipsel-linux-gnu-as`, `mipsel-linux-gnu-ld`, and `mipsel-linux-gnu-objcopy`. When `toolchain` is omitted, exactly one of those paths selects the tools. psd does not include an assembler, a linker, a compiler, or a DOS emulator.

`psd exe check` with `--delinks`, or with `-c`, links a delink and compares it to the load image.

`psd exe delink` splits a PS-X EXE, or a raw overlay, into relocatable PSYQ `.obj` files, the same kind of object the PsyQ assembler writes. It reads `delinks.txt`, `symbols.txt`, and `relocs.txt`. Bytes no source file claims are written as `_psd_gap` objects. Each module also gets `<name>.lnk`, a PSYLINK command file that places those objects at their original addresses. `psd exe check` links that file with PSYLINK and compares the result to the load image.

`psd.json` looks like this:

```json
{
  "toolchain": "psyq",
  "psyq": "C:/psyq36",
  "dosbox": "C:/DOSBox-X/dosbox-x.exe",
  "psyq40": "C:/psyq40",
  "gnu": "/usr"
}
```

`psyq` runs the DOS programs through that emulator. `psyq40` runs the Windows programs directly. On Linux and macOS, a PsyQ 4.0 executable is run with Wine. On Windows, an ELF GNU tool runs through WSL.

A JSON file passed with `-c` can list several modules. Paths in that file are relative to the JSON file. `-o` overrides the JSON `output` directory. The executable form and `-c` are separate; passing both is an error.

Each module needs `name`, `object` (the PS-X EXE or raw image), `delinks`, `symbols`, and `relocs`. A raw image sets `base` to its load address, and `gp` when an instruction uses gp. Relocation kinds are `jump`, `branch`, `hi`, `lo`, `gprel`, and `word`.
