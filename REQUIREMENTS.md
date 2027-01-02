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

`psd exe disasm` writes a MIPS listing. It does not target one assembler. Passing `--base <addr>` disassembles raw overlay images that do not have a PS-X EXE header using that load address for byte 0 (executables still use the load address in their header). `psd exe check -a` assembles that listing and compares the bytes to the executable or raw overlay (taking the load address from `executable.ld` and skipping an empty header section; for `cfc`/`mfc` immediately followed by a coprocessor load/store with the same register number, it emits `.word` so `ASPSX 2.34` does not insert a spurious `nop`). The tools are named by `psd.json` in the same directory as the psd executable. `toolchain` is `psyq`, `psyq40`, or `gnu`. `psyq` is the directory of the DOS `ASPSX.EXE` and `PSYLINK.EXE` (plus `CPPPSX.EXE`, `CC1PSX.EXE`, and `GO32.EXE` for C compilation), and `dosbox` is the DOS emulator that runs them. `psyq40` is the directory of PsyQ 4.0 or later, whose `ASPSX.EXE` and `PSYLINK.EXE` are Windows programs. `gnu` is the `usr` directory of `binutils-mipsel-linux-gnu`, whose `bin` directory contains `mipsel-linux-gnu-as`, `mipsel-linux-gnu-ld`, and `mipsel-linux-gnu-objcopy`. When `toolchain` is omitted, exactly one of those paths selects the tools. psd does not include an assembler, a linker, a compiler, or a DOS emulator.

`psd exe check` with `--delinks`, or with `-c`, links a delink and compares it to the load image.

`psd exe delink` splits a PS-X EXE, or a raw overlay, into relocatable PSYQ `.obj` files, the same kind of object the PsyQ assembler writes. It reads `delinks.txt`, `symbols.txt`, and `relocs.txt`. Bytes no source file claims are written as `_psd_gap` objects. Each module also gets `<name>.lnk`, a PSYLINK command file that places those objects at their original addresses. `psd exe check` links that file with PSYLINK and compares the result to the load image.

A protected range is a span of addresses that no source file may own, such as an embedded image. Each line of the list is `module start size`, for example `GAME.BIN 0x800A0000 0x2000`. `module` is the module name or the file name of its binary, ignoring case, and `#` starts a comment. `protected_ranges` at the top of a `-c` config or build manifest names the list. Without it, psd uses `do-not-touch-ranges.txt` in the directory of the delinks file when that file exists. `psd exe delink`, `check`, `link`, `build`, `unit`, `slice`, and `merge` fail when a source file in `delinks.txt` overlaps a protected range, and `psd exe slice` and `psd exe context` refuse to work inside one. Symbols and relocations may still point into a range, so code can reference it as `extern`. `psd exe context` marks such references and hides their bytes. A malformed line, or a range outside every section of its module, is an error.

`psd.json` looks like this:

```json
{
  "toolchain": "psyq",
  "psyq": "C:/psyq36",
  "dosbox": "C:/DOSBox-X/dosbox-x.exe",
  "psyq40": "C:/psyq40",
  "gnu": "/usr",
  "compilers": {
    "psyq35": {"toolchain": "psyq", "psyq": "C:/psyq35"},
    "psyq36": {"toolchain": "psyq40", "psyq40": "C:/psyq40"}
  }
}
```

`psyq` runs the DOS programs through that emulator. `psyq40` runs the Windows programs directly. On Linux and macOS, a PsyQ 4.0 executable is run with Wine. On Windows, an ELF GNU tool runs through WSL.

`compilers` is optional. Each name is a profile `psd exe compile` and `psd exe build` can select. A profile's `toolchain` is `psyq` or `psyq40`. An empty `psyq`, `psyq40`, or `dosbox` uses the value at the top of the file. `preprocessor`, `compiler`, and `assembler` name the programs and default to `CPPPSX.EXE`, `CC1PSX.EXE`, and `ASPSX.EXE`. Paths in the file are relative to `psd.json`. A project can keep those paths out of the source tree.

A JSON file passed with `-c` can list several modules. Paths in that file are relative to the JSON file. `-o` overrides the JSON `output` directory. The executable form and `-c` are separate; passing both is an error.

Each module needs `name`, `object` (the PS-X EXE or raw image), `delinks`, `symbols`, and `relocs`. A raw image sets `base` to its load address, and `gp` when an instruction uses gp. Relocation kinds are `jump`, `branch`, `hi`, `lo`, `gprel`, and `word`.

`psd exe slice -m <module> --start <addr> --count <n>` gives a range of functions to a `.c` file. It adds the file to `delinks.txt` and the manifest, or extends an adjacent file, and writes the symbols and relocations the code needs. Every `j` and `jal` gets a relocation, and a jump inside a function is written as an offset from that function. Addresses outside every section get none. For each `switch` jump table GCC emitted, the file also owns that part of `.rodata`, with a symbol for the table and a `word` relocation for each entry. When the tables of two neighbors cannot share one `.rodata` range, `psd exe slice` and `psd exe merge` keep the files separate. `psd exe slice` prints a note when it leaves a table out. A new `.c` file includes `common.h` or `types.h`, whichever exists, and `<module>.h` when that exists.

`psd exe diff target.obj compiled.obj` compares two PsyQ LNK version 2 objects, including the local symbols, section-relative relocations, and debug records written by ASPSX. It disassembles each code word and prints the relocation at that offset. A relocation names a symbol or, when ASPSX used a section base, that section. `--symbol` limits the diff to one defined function and does not stop at an ASPSX local label inside it. `--section` limits it to one section. `.rodata` and `.rdata` are the same section. `-C` is the number of unchanged instructions to show around a difference. `--json` prints one JSON object and no other text. The command exits 0 when the bytes and relocations match, 1 when they differ, and 2 when the arguments or the objects cannot be read. A relocation difference is reported on its own when the instruction mnemonic and the registers outside the relocated field are the same.

When `psd exe unit` finds that a file differs only in its relocations, the linked bytes decide. If a relocation is known to point elsewhere, psd names both addresses and fails. Otherwise it links the compiled object into the module and reports an exact match when the bytes equal the original. With `--symbol`, only that function's bytes are compared. A `[link]` line, or `link` in JSON, explains the outcome. Code that uses a raw address where `relocs.txt` has a relocation still fails. `psd exe unit` and `psd exe build` also resolve symbols from the modules a module links against, even when `relocs.txt` does not use them.

`psd exe link` runs PSYLINK on a delink, or on a `.lnk` script passed with `--script`, and writes a PS-X EXE or a raw overlay. `--override name=compiled.obj` may be repeated. The name matches an `include` path, that path without its extension, or a bare file name, so `src/main.c` replaces `include src/main.obj`. A `--override` value with no `=` is a directory, and an include is replaced when that relative path exists there. `-o` is the PS-X EXE, the raw overlay, or a directory when more than one module is linked. The PS-X EXE keeps the 2048-byte header of the reference executable, checks the linked load address against that header, and pads the payload to a multiple of 2048 bytes. `--base` on a script, or a reference file that is not a PS-X EXE, writes the load image with no header. `--verify` compares the result byte for byte and names the first offset that differs. The command exits 0 when the write succeeds and the verification matches, 1 when the tools fail or the bytes differ, and 2 when the arguments are incomplete. When a command file includes more than the 254 objects PSYLINK 2.37 accepts by default, psd passes a `/n` limit large enough for them. The limit does not change the linked output.

`psd exe compile src/main.c -o build/main.obj` runs the configured preprocessor, `CC1PSX`, and `ASPSX`. For DOS PsyQ, the source is staged as `src.c`, `CPPPSX.EXE` receives its arguments via `cpp.rsp` (with positional `src.c src.i` and forward-slash `-I` paths), and `GO32.EXE` is located on `PATH` from the `psyq` directory. `-I` and `-D` are repeated. `-O0`, `-O1`, `-O2`, `-O3`, `--optimize`, `-G0`, `-G8`, and `--small-data` select the compiler flags. `--compiler` selects a profile. `--config` selects a `psd.json` other than the one next to the executable.

`psd exe build build.json` reads a manifest, delinks every module once, compiles each `.c` file whose source, headers, flags, or compiler changed, links the compiled objects in place of the delinked ones, and compares each result to its retail binary. Overlays are linked from those same linker scripts, so a relocation into another module still resolves. The cache is `cache.json` in the build directory. `-o` overrides the manifest `output` directory. `--diff` prints an object diff when a module does not match. The command exits 0 when every module matches, 1 when a compile, link, or comparison fails, and 2 when the manifest or the arguments are not usable.

A build manifest looks like this. Paths are relative to the manifest. `delink` defaults to the `file` string as written, which is the name in `delinks.txt`.

```json
{
  "output": "build",
  "protected_ranges": "config/do-not-touch-ranges.txt",
  "compiler": "psyq36",
  "includes": ["include"],
  "defines": ["GAME=1"],
  "optimize": "O2",
  "small_data": "G8",
  "modules": [
    {
      "name": "main",
      "object": "SLUS_000.01",
      "delinks": "delinks.txt",
      "symbols": "symbols.txt",
      "relocs": "relocs.txt",
      "compiler_ranges": [
        {"start": "0x80020000", "end": "0x80040000", "compiler": "psyq35", "optimize": "O3", "small_data": "G0", "auto_merge": false}
      ],
      "sources": [
        {"file": "src/main.c", "compiler": "psyq35", "optimize": "O1"}
      ]
    }
  ]
}
```

`optimize` is `O0`, `O1`, `O2`, or `O3`. `small_data` is `G0` or `G8`. A source entry can be a path or an object. Only `.c` files are compiled. `includes` and `defines` on a source are added to the module and manifest lists. `compiler`, `optimize`, and `small_data` on a source replace the module value, which replaces the manifest value.

`compiler_ranges` on a module gives compiler settings to every source whose code in `delinks.txt` lies between `start` and `end`. `end` is exclusive. A range can set `compiler`, `optimize`, and `small_data`. A value on the source replaces the range value, and the range value replaces the module value. Ranges in one module cannot overlap, and a source cannot cross the edge of a range. `psd exe build`, `psd exe unit`, `psd exe slice`, `psd exe merge`, and `psd exe context` all use these ranges. `"auto_merge": false` stops `psd exe slice` and `psd exe merge` from joining adjacent files in the range on their own, which suits prebuilt libraries and `-O3` code. `psd exe slice --file` still extends a named neighbor. `note` is text that `psd exe context` shows for functions in the range.
