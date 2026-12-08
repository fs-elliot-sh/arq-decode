# arq-decode

Arq Decode is a local Windows tool for .NET decompilation and static analysis of
PE executables and libraries. It includes a console interface and a WPF viewer.
Analysis does not require an account or upload the input file.

In the WPF viewer, press **Ctrl+F** to search the text currently displayed in
the code editor. Use **F3** and **Shift+F3** to move through matches. Search
does not edit or upload the displayed content; its panel follows the current
document as you select another result in the file tree. The search panel is
localized to Russian when the Windows UI language is Russian.

Supported workflows include C#/IL decompilation, .NET project reconstruction,
x86/x64 disassembly, PE metadata and language detection, PyInstaller extraction,
and reconstruction of available Rust structure. Recovery depends on the input;
native binaries do not generally contain their original source code.

## Build

Install the .NET 8 SDK, then run:

```powershell
dotnet restore ArqDecode.sln
dotnet build ArqDecode.sln -c Release --no-restore
```

The console build is `src/ArqDecode.Cli/bin/Release/net8.0-windows/arqdecode.exe`.
Building the solution does not launch the GUI or analyse any sample files.
Python source recovery can use separately supplied `pycdc`/`pycdas` or a suitable
Python interpreter; metadata, hashing and JSON reports need none of these tools.

## Console commands

```powershell
arqdecode info application.dll
arqdecode hash application.dll
arqdecode report application.dll
arqdecode report application.exe -o analysis.json
arqdecode decompile application.dll -o application.cs
arqdecode decompile application.dll --il -o application.il
arqdecode list application.dll
arqdecode decompile application.dll --type 'Example.Account'
arqdecode decompile application.dll --type 'Example.Outer+Inner' --il
arqdecode decompile application.dll --type 'Example.Container`1' -o container.cs
arqdecode decompile application.dll --project -o recovered-project
arqdecode disasm native.exe -n 100
arqdecode lang native.exe
```

`list` prints reflection definition names that can be copied into `--type`.
Selection is exact and case-sensitive within the input module: nested types use
`+`, and generic definitions retain their backtick and arity. A global type uses
its simple name. Literal reflection punctuation in metadata names is escaped
with a backslash. Quote names in your shell, especially names containing backticks.
Unknown or ambiguous names fail without creating output. Selecting a type
includes its own members and nested types; unrelated sibling types are excluded.
`--type` supports C#, `--il` and `-o`, and cannot be combined with `--project`.
Output files for selected types must be new; existing files and the input are
preserved. The `-o` file outputs from `decompile` (without `--project`),
`disasm`, `code`, and `report` require a new path and never replace an existing
file, including the input. `decompile --project` writes a project directory.
`list --all` includes compiler-generated types.

`report` produces one JSON document on stdout, or writes a new UTF-8 file with
`-o`/`--output`. It rejects an existing destination, including the input file.
Diagnostics go to stderr and errors return a nonzero exit code. It reads the
input as data and does not start it, decompile code or invoke Python tools.

Report schema 1 includes the file name, size, MD5/SHA-256, architecture, entry
point information and language evidence. Managed reports include assembly
identity, target framework, type/method counts and references. Native reports
include section locations, permissions and entropy, import counts, named export
count and Imphash when available. The output omits the absolute input path and
generation time so identical input files with the same name produce the same
report. Metadata and language detection retain the limits of the PE parsers and
their heuristics; the report is not an exhaustive assessment of a program.

`hash` calculates MD5 and SHA-256 for both managed and native PE inputs. Native
inputs also show available Imphash and section entropy. MD5 is provided as a
file fingerprint for compatibility with analysis tooling.

## Regression checks

After building, run the console tests and include the actual CLI build:

```powershell
$cli = (Resolve-Path 'src/ArqDecode.Cli/bin/Release/net8.0-windows/arqdecode.dll').Path
& 'tests/ArqDecode.RegressionTests/bin/Release/net8.0/ArqDecode.RegressionTests.exe' --cli $cli
```

Tests cover archive boundaries, process timeouts, Python recovery helpers,
fingerprint vectors, report metadata, JSON output and protection of source and
existing output files. Type checks cover exact names, nested/generic selection,
namespace collisions, list-to-selection round trips and malformed metadata.
Test PE fixtures are generated as data and never run.
CLI checks use redirected streams and create no windows. Two file symlink
checks may be skipped when Windows denies symlink creation. Running the test
executable without `--cli` skips the CLI-specific checks explicitly.

GUI changes have been compiled and statically reviewed. GUI runtime checks
remain deferred and are not implied by passing console tests.
