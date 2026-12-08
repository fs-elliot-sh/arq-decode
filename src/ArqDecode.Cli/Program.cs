using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using ArqDecode.Core;

namespace ArqDecode.Cli;

/// <summary>
/// Arq Decode - a .NET assembly decompiler for Windows.
/// This is the CLI/interactive front-end; the engine lives in ArqDecode.Core.
/// </summary>
internal static class Program
{
    private const string Version = "0.3.1";

    [STAThread]
    private static int Main(string[] args)
    {
        // Decompiled sources contain non-ASCII identifiers/strings; keep the console UTF-8.
        try { Console.OutputEncoding = Encoding.UTF8; } catch { /* redirected/legacy console */ }

        try
        {
            return Run(args);
        }
        catch (Decompiler.DecodeException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
        catch (DecodeError ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: unexpected failure: {ex.Message}");
            Console.Error.WriteLine(ex);
            return 2;
        }
    }

    private static int Run(string[] args)
    {
        if (args.Length == 0)
        {
            // Double-clicked from Explorer: no args and a real (non-redirected)
            // console. Give a menu instead of flashing usage and closing.
            if (!Console.IsInputRedirected)
                return RunInteractive();
            PrintUsage();
            return 1;
        }

        string command = args[0].ToLowerInvariant();
        string[] rest = args[1..];

        switch (command)
        {
            case "-h" or "--help" or "help":
                PrintUsage();
                return 0;

            case "-v" or "--version" or "version":
                Console.WriteLine($"Arq Decode {Version}");
                return 0;

            case "repl" or "interactive":
                return RunInteractive();

            case "decompile" or "d":
                return CmdDecompile(rest);

            case "info" or "i":
                return CmdInfo(rest);

            case "hash" or "hashes":
                return CmdHash(rest);

            case "report":
                return CmdReport(rest);

            case "list" or "l":
                return CmdList(rest);

            case "disasm" or "disassemble" or "da":
                return CmdDisasm(rest);

            case "lang" or "language" or "detect":
                return CmdLang(rest);

            case "code" or "source" or "py":
                return CmdCode(rest);

            case "extract" or "unpack":
                return CmdExtract(rest);

            default:
                if (File.Exists(args[0]))
                {
                    if (args.Length == 1 && !Console.IsInputRedirected)
                    {
                        ProcessFileInteractive(Path.GetFullPath(args[0]));
                        Pause();
                        return 0;
                    }
                    return CmdDecompile(args);
                }
                throw new DecodeError($"unknown command '{args[0]}'. Try 'arqdecode --help'.");
        }
    }

    // ---- decompile ---------------------------------------------------------

    private static int CmdDecompile(string[] args)
    {
        string? input = null;
        string? output = null;
        string? typeName = null;
        bool asProject = false;
        bool asIL = false;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a)
            {
                case "-o" or "--output":
                    if (output is not null) throw new DecodeError("decompile accepts only one output path.");
                    output = Expect(args, ref i, "-o/--output");
                    if (string.IsNullOrWhiteSpace(output) || output.StartsWith('-'))
                        throw new DecodeError("option -o/--output expects an output path.");
                    break;
                case "--type":
                    if (typeName is not null) throw new DecodeError("decompile accepts only one --type selector.");
                    typeName = Expect(args, ref i, "--type");
                    if (string.IsNullOrWhiteSpace(typeName) || typeName.StartsWith('-'))
                        throw new DecodeError("option --type expects a non-empty reflection type name.");
                    break;
                case "-p" or "--project":
                    asProject = true;
                    break;
                case "--il":
                    asIL = true;
                    break;
                default:
                    if (a.StartsWith('-'))
                        throw new DecodeError($"unknown option '{a}' for decompile.");
                    if (input is not null)
                        throw new DecodeError("more than one input file given.");
                    if (string.IsNullOrWhiteSpace(a)) throw new DecodeError("decompile expects an input file.");
                    input = a;
                    break;
            }
        }

        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode decompile <file.dll|file.exe> [--type name] [-o out] [--project] [--il]");
        if (typeName is not null && asProject)
            throw new DecodeError("--type cannot be combined with --project.");

        string path = RequireFile(input);

        try
        {
            if (asProject)
            {
                string dir = output ?? Path.Combine(
                    Directory.GetCurrentDirectory(),
                    Path.GetFileNameWithoutExtension(path) + ".decompiled");
                Decompiler.DecompileToProject(path, dir);
                Console.Error.WriteLine($"Decompiled project written to: {dir}");
                return 0;
            }

            string code = typeName is null
                ? (asIL ? Decompiler.DecompileWholeToIL(path) : Decompiler.DecompileWhole(path))
                : (asIL ? Decompiler.DecompileTypeToIL(path, typeName) : Decompiler.DecompileType(path, typeName));
            if (output is null)
            {
                Console.Out.Write(code);
                if (!code.EndsWith('\n')) Console.Out.WriteLine();
            }
            else
            {
                if (typeName is null)
                    WriteNewTextFile(output, code);
                else
                {
                    using var destination = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    using var writer = new StreamWriter(destination, new UTF8Encoding(false));
                    writer.Write(code);
                }
                Console.Error.WriteLine($"Decompiled {(asIL ? "IL" : "C#")} written to: {output} ({code.Length:N0} chars)");
            }
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException
            or ArgumentException or NotSupportedException)
        {
            throw new DecodeError($"could not decompile: {ex.Message}");
        }
    }

    // ---- info --------------------------------------------------------------

    private static int CmdInfo(string[] args)
    {
        if (args.Length == 0)
            throw new DecodeError("no input file. Usage: arqdecode info <file>");
        PrintInfo(RequireFile(args[0]));
        return 0;
    }

    private static void WriteNewTextFile(string path, string content)
    {
        string? temporaryPath = null;
        bool temporaryCreated = false;
        try
        {
            string fullPath = Path.GetFullPath(path);
            string directory = Path.GetDirectoryName(fullPath)!;
            string fileName = Path.GetFileName(fullPath);
            temporaryPath = Path.Combine(directory, $".{fileName}.{Guid.NewGuid():N}.tmp");
            using (var destination = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                temporaryCreated = true;
                using var writer = new StreamWriter(destination, new UTF8Encoding(false));
                writer.Write(content);
            }
            // The same-directory move publishes the fully written file and rejects
            // an existing destination without replacing it, even if it appeared meanwhile.
            File.Move(temporaryPath, fullPath);
            temporaryCreated = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException)
        {
            if (temporaryCreated && temporaryPath is not null)
            {
                try { File.Delete(temporaryPath); }
                catch { /* Preserve the original write error. */ }
            }
            throw new DecodeError($"could not create output file '{path}': {ex.Message}");
        }
    }

    private static int CmdHash(string[] args)
    {
        if (args.Length == 0)
            throw new DecodeError("no input file. Usage: arqdecode hash <file>");

        string path = RequireFile(args[0]);
        if (Decompiler.IsManaged(path))
        {
            var info = Decompiler.GetInfo(path);
            Console.WriteLine($"File:     {Path.GetFileName(path)}");
            Console.WriteLine($"Size:     {info.Size:N0} bytes");
            Console.WriteLine($"Kind:     .NET Assembly ({info.TargetFramework})");
            var hashes = FileHashes.Compute(path);
            Console.WriteLine($"MD5:      {hashes.Md5}");
            Console.WriteLine($"SHA-256:  {hashes.Sha256}");
            return 0;
        }

        var m = NativeModule.Load(path);
        Console.WriteLine($"File:     {Path.GetFileName(path)}");
        Console.WriteLine($"Size:     {new FileInfo(path).Length:N0} bytes");
        Console.WriteLine($"MD5:      {m.Md5}");
        Console.WriteLine($"SHA-256:  {m.Sha256}");
        if (!string.IsNullOrEmpty(m.Imphash))
            Console.WriteLine($"Imphash:  {m.Imphash}");

        Console.WriteLine("\nSections entropy:");
        foreach (var s in m.Sections)
            Console.WriteLine($"  {s.Name,-9} 0x{s.VirtualAddress,-8:X} raw: {s.RawSize,-8} entropy: {s.Entropy:F2} {(s.IsPackedOrEncrypted ? "[PACKED/ENCRYPTED]" : "")}");

        return 0;
    }

    private static int CmdReport(string[] args)
    {
        string? input = null;
        string? output = null;
        for (int i = 0; i < args.Length; i++)
        {
            string argument = args[i];
            if (argument is "-o" or "--output")
            {
                if (output is not null) throw new DecodeError("report accepts only one output path.");
                output = Expect(args, ref i, argument);
                if (string.IsNullOrWhiteSpace(output) || output.StartsWith('-'))
                    throw new DecodeError($"option {argument} expects an output path.");
            }
            else
            {
                if (argument.StartsWith('-')) throw new DecodeError($"unknown option '{argument}' for report.");
                if (input is not null) throw new DecodeError("more than one input file given.");
                if (string.IsNullOrWhiteSpace(argument)) throw new DecodeError("report expects an input file.");
                input = argument;
            }
        }
        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode report <file> [-o out.json]");

        string path = RequireFile(input);
        try
        {
            var report = StaticAnalysisReport.Create(path);
            string json = JsonSerializer.Serialize(report, new JsonSerializerOptions
            {
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                WriteIndented = true,
            });
            if (output is null)
            {
                Console.Out.WriteLine(json);
            }
            else
            {
                // CreateNew rejects existing files, including the analysed input,
                // symlinks and hard links, without truncating their contents.
                using var destination = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                using var writer = new StreamWriter(destination, new UTF8Encoding(false));
                writer.WriteLine(json);
            }
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException
            or ArgumentException or NotSupportedException or System.Security.Cryptography.CryptographicException)
        {
            throw new DecodeError($"could not create report: {ex.Message}");
        }
    }

    /// <summary>Prints metadata for a file; returns true if it is a managed assembly.</summary>
    private static bool PrintInfo(string path)
    {
        var info = Decompiler.GetInfo(path);

        Console.WriteLine($"File:            {info.Path}");
        Console.WriteLine($"Size:            {info.Size:N0} bytes");
        Console.WriteLine($"Machine:         {info.Machine}");
        Console.WriteLine($"Kind:            {(info.IsManaged ? ".NET (managed)" : "native (unmanaged)")}");

        if (!info.IsManaged)
        {
            PrintNativeInfo(path);
            return false;
        }

        Console.WriteLine($"Assembly:        {info.AssemblyName ?? "(module without assembly manifest)"}");
        if (info.Version is not null) Console.WriteLine($"Version:         {info.Version}");
        if (info.Culture is not null) Console.WriteLine($"Culture:         {info.Culture}");
        if (!string.IsNullOrEmpty(info.TargetFramework))
            Console.WriteLine($"TargetFramework: {info.TargetFramework}");
        Console.WriteLine($"Types:           {info.TypeCount:N0}");
        Console.WriteLine($"Methods:         {info.MethodCount:N0}");
        Console.WriteLine($"EntryPoint:      {(info.HasEntryPoint ? "yes (executable)" : "no (library)")}");

        Console.WriteLine();
        Console.WriteLine("References:");
        foreach (var r in info.References)
            Console.WriteLine($"  {r.Name,-34} {r.Version}");
        return true;
    }

    /// <summary>Print PE details for a native (non-.NET) binary.</summary>
    private static void PrintNativeInfo(string path)
    {
        var m = NativeModule.Load(path);
        var lang = LanguageDetector.Detect(path);
        Console.Write(m.GetSummary(lang));
    }

    // ---- disasm ------------------------------------------------------------

    private static int CmdDisasm(string[] args)
    {
        string? input = null;
        string? output = null;
        string? sectionName = null;
        int? limit = null;
        bool wholeSection = false;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a)
            {
                case "-o" or "--output": output = Expect(args, ref i, "-o/--output"); break;
                case "-s" or "--section": sectionName = Expect(args, ref i, "-s/--section"); wholeSection = true; break;
                case "-n" or "--count": limit = int.Parse(Expect(args, ref i, "-n/--count")); break;
                case "--full": wholeSection = true; break;
                default:
                    if (a.StartsWith('-')) throw new DecodeError($"unknown option '{a}' for disasm.");
                    if (input is not null) throw new DecodeError("more than one input file given.");
                    input = a;
                    break;
            }
        }
        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode disasm <file> [-s <section>] [-n <count>] [--full] [-o out]");

        string path = RequireFile(input);
        if (Decompiler.IsManaged(path))
            throw new DecodeError($"'{Path.GetFileName(path)}' is a .NET assembly — use 'decompile --il' to view IL bytecode.");

        var m = NativeModule.Load(path);

        string listing;
        if (sectionName is not null)
        {
            var sec = m.Sections.FirstOrDefault(s =>
                          string.Equals(s.Name, sectionName, StringComparison.OrdinalIgnoreCase))
                      ?? throw new DecodeError($"section '{sectionName}' not found. Available: " +
                                               string.Join(", ", m.Sections.Select(s => s.Name)));
            listing = m.Disassemble(sec, limit ?? 100_000);
        }
        else if (wholeSection)
        {
            var sec = m.CodeSection ?? throw new DecodeError("no executable section found.");
            listing = m.Disassemble(sec, limit ?? 100_000);
        }
        else
        {
            listing = m.DisassembleEntryPoint(limit ?? 200);
        }

        if (output is null)
            Console.Out.Write(listing);
        else
        {
            WriteNewTextFile(output, listing);
            Console.Error.WriteLine($"Disassembly written to: {output} ({listing.Length:N0} chars)");
        }
        return 0;
    }

    // ---- lang --------------------------------------------------------------

    private static int CmdLang(string[] args)
    {
        if (args.Length == 0)
            throw new DecodeError("no input file. Usage: arqdecode lang <file>");
        var r = LanguageDetector.Detect(RequireFile(args[0]));
        Console.WriteLine($"Language:   {r.Language}");
        Console.WriteLine($"Toolchain:  {r.Detail}");
        Console.WriteLine($"Extractable code: {(r.CanExtractCode ? "yes" : "no")}");
        Console.WriteLine("Evidence:");
        foreach (var e in r.Evidence) Console.WriteLine($"  - {e}");
        return 0;
    }

    // ---- code (Python source/bytecode recovery, Rust structure recovery) --

    private static int CmdCode(string[] args)
    {
        string? input = null, output = null, only = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a)
            {
                case "-o" or "--output": output = Expect(args, ref i, "-o/--output"); break;
                case "-e" or "--entry": only = Expect(args, ref i, "-e/--entry"); break;
                default:
                    if (a.StartsWith('-')) throw new DecodeError($"unknown option '{a}' for code.");
                    input = a;
                    break;
            }
        }
        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode code <file> [-e <script>] [-o out]");

        string path = RequireFile(input);
        var lang = LanguageDetector.Detect(path);

        // Rust binary analysis & code recovery
        if (lang.Language == "Rust" || RustAnalyzer.LooksLikeRust(path))
        {
            Console.Error.WriteLine($"Analyzing Rust binary: {Path.GetFileName(path)}...");
            var rust = RustAnalyzer.Analyze(path);
            Console.Error.WriteLine($"Rust recovery: {rust.Crates.Count} crate(s), {rust.SourceFiles.Count} source file(s), {rust.PanicPoints.Count} panic assertion(s).");

            if (output is null)
                Console.Out.Write(rust.ReconstructedCode);
            else
            {
                WriteNewTextFile(output, rust.ReconstructedCode);
                Console.Error.WriteLine($"Reconstructed Rust code written to: {output} ({rust.ReconstructedCode.Length:N0} chars)");
            }
            return 0;
        }

        if (!PyInstallerArchive.Looks(path))
        {
            throw new DecodeError(
                $"'{Path.GetFileName(path)}' is {lang.Language} ({lang.Detail}). " +
                "Source/structure recovery is supported for Python (PyInstaller) and Rust binaries. " +
                (lang.Language == ".NET" ? "Use 'decompile' for .NET." : "Use 'disasm' for native code."));
        }

        var arc = PyInstallerArchive.Load(path);
        var scripts = arc.UserScripts.ToList();
        if (only is not null)
            scripts = scripts.Where(s => s.Name.Contains(only, StringComparison.OrdinalIgnoreCase)).ToList();
        if (scripts.Count == 0)
            throw new DecodeError("no user scripts found in the archive (try 'extract' to see all entries).");

        string? py = PythonCodeRecovery.FindPython(arc.PythonVersion);
        string? pycdc = PythonCodeRecovery.FindPycdc();
        string via = pycdc is not null ? "pycdc (real source)"
                   : py is not null ? $"{Path.GetFileName(py)} (bytecode)"
                   : "(no decompiler — raw strings)";
        Console.Error.WriteLine($"PyInstaller: Python {arc.PythonVersionText}, {arc.Entries.Count} entries, " +
                                $"{scripts.Count} user script(s). Recovery via: {via}");

        var sb = new StringBuilder();
        foreach (var s in scripts)
        {
            var rec = PythonCodeRecovery.Recover(arc, s, py);
            sb.Append("# ======== ").Append(s.Name).Append("  [").Append(rec.Kind).Append("] ========\r\n");
            sb.Append(rec.Text).Append("\r\n\r\n");
        }
        string result = sb.ToString();

        if (output is null)
            Console.Out.Write(result);
        else
        {
            WriteNewTextFile(output, result);
            Console.Error.WriteLine($"Code written to: {output} ({result.Length:N0} chars)");
        }
        return 0;
    }

    // ---- extract (dump all PyInstaller members) ----------------------------

    private static int CmdExtract(string[] args)
    {
        string? input = null, output = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a)
            {
                case "-o" or "--output": output = Expect(args, ref i, "-o/--output"); break;
                default:
                    if (a.StartsWith('-')) throw new DecodeError($"unknown option '{a}' for extract.");
                    input = a;
                    break;
            }
        }
        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode extract <file> [-o <dir>]");

        string path = RequireFile(input);
        if (!PyInstallerArchive.Looks(path))
            throw new DecodeError($"'{Path.GetFileName(path)}' is not a PyInstaller archive.");

        var arc = PyInstallerArchive.Load(path);
        string dir = output ?? Path.Combine(Directory.GetCurrentDirectory(),
            Path.GetFileNameWithoutExtension(path) + ".extracted");
        var written = arc.ExtractAll(dir);
        Console.Error.WriteLine($"Extracted {written.Count} member(s) to: {dir}");
        Console.Error.WriteLine($"Python {arc.PythonVersionText}. Scripts/modules saved as .pyc " +
                                "(feed to a decompiler, or use 'arqdecode code' for a listing).");
        return 0;
    }

    // ---- list --------------------------------------------------------------

    private static int CmdList(string[] args)
    {
        string? input = null;
        bool all = false;
        foreach (var a in args)
        {
            if (a is "--all" or "-a") all = true;
            else if (a.StartsWith('-')) throw new DecodeError($"unknown option '{a}' for list.");
            else
            {
                if (input is not null) throw new DecodeError("more than one input file given.");
                input = a;
            }
        }
        if (input is null)
            throw new DecodeError("no input file. Usage: arqdecode list <file> [--all]");

        var names = Decompiler.ListTypeNames(RequireFile(input), includeCompilerGenerated: all);
        foreach (var n in names) Console.WriteLine(n);
        Console.Error.WriteLine($"{names.Count:N0} type(s).");
        return 0;
    }

    // ---- interactive mode (double-click / drag-and-drop) -------------------

    private static int RunInteractive()
    {
        Console.WriteLine($"Arq Decode {Version} — интерактивный режим");
        Console.WriteLine("Нажми Enter (пустая строка) — откроется выбор файла в проводнике.");
        Console.WriteLine("Или вставь/впиши путь к .dll/.exe и нажми Enter.");
        Console.WriteLine("'q' + Enter — выход.");

        while (true)
        {
            Console.WriteLine();
            Console.Write("Файл (Enter — выбрать в проводнике)> ");
            string? line = Console.ReadLine();
            if (line is null) break;
            line = line.Trim().Trim('"', '\'').Trim();

            if (line is "q" or "quit" or "exit") break;

            if (line.Length == 0)
            {
                if (Console.IsInputRedirected) break;
                string picked = PickSingleFile();
                if (!string.IsNullOrEmpty(picked) && File.Exists(picked))
                {
                    try { ProcessFileInteractive(picked); }
                    catch (Exception ex) { Console.WriteLine($"Ошибка: {ex.Message}"); }
                }
                continue;
            }

            if (!File.Exists(line))
            {
                Console.WriteLine($"Не найден файл: {line}");
                continue;
            }

            try { ProcessFileInteractive(Path.GetFullPath(line)); }
            catch (Exception ex) { Console.WriteLine($"Ошибка: {ex.Message}"); }
        }
        return 0;
    }

    /// <summary>Pure Win32 native Explorer file picker without WinForms dependency.</summary>
    private static string PickSingleFile()
    {
        var ofn = new OpenFileName
        {
            structSize = Marshal.SizeOf<OpenFileName>(),
            filter = "All Supported Files (*.dll;*.exe;*.pyc)\0*.dll;*.exe;*.pyc\0All Files (*.*)\0*.*\0\0",
            file = new string(new char[2048]),
            maxFile = 2048,
            title = "Выберите файл для декомпиляции или анализа",
            flags = 0x00080000 | 0x00001000 | 0x00000800 | 0x00000008, // OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
        };

        if (GetOpenFileName(ref ofn))
        {
            return ofn.file.TrimEnd('\0').Trim();
        }
        return "";
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct OpenFileName
    {
        public int structSize;
        public IntPtr dlgOwner;
        public IntPtr instance;
        public string filter;
        public string customFilter;
        public int maxCustFilter;
        public int filterIndex;
        public string file;
        public int maxFile;
        public string fileTitle;
        public int maxFileTitle;
        public string initialDir;
        public string title;
        public int flags;
        public short fileOffset;
        public short fileExtension;
        public string defExt;
        public IntPtr custData;
        public IntPtr hook;
        public string templateName;
        public IntPtr reservedPtr;
        public int reservedInt;
        public int flagsEx;
    }

    [DllImport("comdlg32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool GetOpenFileName(ref OpenFileName ofn);

    /// <summary>Show info for one file, then offer save/build actions.</summary>
    private static void ProcessFileInteractive(string path)
    {
        Console.WriteLine();
        if (!PrintInfo(path))
        {
            ProcessNativeInteractive(path);
            return;
        }

        Console.WriteLine();
        Console.WriteLine("Что сделать?");
        Console.WriteLine("  [1] Сохранить C# рядом с файлом  (<имя>.cs)");
        Console.WriteLine("  [2] Восстановить проект рядом    (<имя>.decompiled\\)");
        Console.WriteLine("  [3] Показать C# в окне (первые строки)");
        Console.WriteLine("  [4] Показать CIL / IL байткод");
        Console.WriteLine("  [Enter] Пропустить / другой файл");
        Console.Write("> ");
        string choice = (Console.ReadLine() ?? "").Trim();

        string dir = Path.GetDirectoryName(path) ?? ".";
        string stem = Path.GetFileNameWithoutExtension(path);

        switch (choice)
        {
            case "1":
            {
                string outFile = Path.Combine(dir, stem + ".cs");
                string code = Decompiler.DecompileWhole(path);
                File.WriteAllText(outFile, code, new UTF8Encoding(false));
                Console.WriteLine($"Сохранено: {outFile} ({code.Length:N0} символов)");
                break;
            }
            case "2":
            {
                string outDir = Path.Combine(dir, stem + ".decompiled");
                Decompiler.DecompileToProject(path, outDir);
                Console.WriteLine($"Проект восстановлен: {outDir}");
                break;
            }
            case "3":
            {
                string code = Decompiler.DecompileWhole(path);
                var lines = code.Split('\n');
                int show = Math.Min(lines.Length, 60);
                Console.WriteLine();
                for (int i = 0; i < show; i++) Console.WriteLine(lines[i].TrimEnd('\r'));
                if (lines.Length > show)
                    Console.WriteLine($"... (ещё {lines.Length - show} строк; сохрани через [1])");
                break;
            }
            case "4":
            {
                string il = Decompiler.DecompileWholeToIL(path);
                var lines = il.Split('\n');
                int show = Math.Min(lines.Length, 60);
                Console.WriteLine();
                for (int i = 0; i < show; i++) Console.WriteLine(lines[i].TrimEnd('\r'));
                if (lines.Length > show)
                    Console.WriteLine($"... (ещё {lines.Length - show} строк)");
                break;
            }
            default:
                break;
        }
    }

    /// <summary>Interactive menu for a native binary: language, code recovery, disassembly.</summary>
    private static void ProcessNativeInteractive(string path)
    {
        var lang = LanguageDetector.Detect(path);
        Console.WriteLine($"Язык/тулчейн:    {lang.Language} ({lang.Detail})");

        string dir = Path.GetDirectoryName(path) ?? ".";
        string stem = Path.GetFileNameWithoutExtension(path);
        bool isPy = PyInstallerArchive.Looks(path);
        bool isRust = lang.Language == "Rust" || RustAnalyzer.LooksLikeRust(path);

        var m = NativeModule.Load(path);

        Console.WriteLine();
        Console.WriteLine("Что сделать?");
        if (isPy)
        {
            Console.WriteLine("  [1] Извлечь код Python (показать)");
            Console.WriteLine("  [2] Сохранить код Python рядом      (<имя>.py)");
            Console.WriteLine("  [3] Распаковать все модули рядом    (<имя>.extracted\\)");
        }
        else if (isRust)
        {
            Console.WriteLine("  [1] Восстановить структуру Rust (показать код/крейты/модули)");
            Console.WriteLine("  [2] Сохранить реконструированный код Rust рядом (<имя>.rs)");
        }
        if (m.CanDisassemble)
            Console.WriteLine("  [4] Дизассемблер от точки входа");
        Console.WriteLine("  [5] Показать сводку и энтропию секций");
        Console.WriteLine("  [Enter] Пропустить / другой файл");
        Console.Write("> ");
        string choice = (Console.ReadLine() ?? "").Trim();

        switch (choice)
        {
            case "1" when isRust:
            case "2" when isRust:
            {
                var rust = RustAnalyzer.Analyze(path);
                if (choice == "1")
                {
                    Console.WriteLine();
                    foreach (var line in rust.ReconstructedCode.Split('\n').Take(60)) Console.WriteLine(line.TrimEnd('\r'));
                    if (rust.ReconstructedCode.Split('\n').Length > 60)
                        Console.WriteLine("... (используйте команду 'code' для полного вывода)");
                }
                else
                {
                    string outFile = Path.Combine(dir, stem + ".rs");
                    File.WriteAllText(outFile, rust.ReconstructedCode, new UTF8Encoding(false));
                    Console.WriteLine($"Сохранено: {outFile} ({rust.ReconstructedCode.Length:N0} символов)");
                }
                break;
            }
            case "1" when isPy:
            case "2" when isPy:
            {
                var arc = PyInstallerArchive.Load(path);
                string? py = PythonCodeRecovery.FindPython(arc.PythonVersion);
                var sb = new StringBuilder();
                foreach (var s in arc.UserScripts)
                {
                    var rec = PythonCodeRecovery.Recover(arc, s, py);
                    sb.Append("# ==== ").Append(s.Name).Append(" [").Append(rec.Kind).Append("] ====\r\n")
                      .Append(rec.Text).Append("\r\n\r\n");
                }
                if (choice == "1")
                {
                    Console.WriteLine();
                    foreach (var line in sb.ToString().Split('\n').Take(60)) Console.WriteLine(line.TrimEnd('\r'));
                }
                else
                {
                    string outFile = Path.Combine(dir, stem + ".py");
                    File.WriteAllText(outFile, sb.ToString(), new UTF8Encoding(false));
                    Console.WriteLine($"Сохранено: {outFile} ({sb.Length:N0} символов)");
                }
                break;
            }
            case "3" when isPy:
            {
                var arc = PyInstallerArchive.Load(path);
                string outDir = Path.Combine(dir, stem + ".extracted");
                var written = arc.ExtractAll(outDir);
                Console.WriteLine($"Распаковано {written.Count} файлов: {outDir}");
                break;
            }
            case "4" when m.CanDisassemble:
                Console.WriteLine();
                Console.Write(m.DisassembleEntryPoint(40));
                break;
            case "5":
                Console.WriteLine();
                Console.Write(m.GetSummary(lang));
                break;
            default:
                break;
        }
    }

    private static void Pause()
    {
        if (Console.IsInputRedirected) return;
        Console.WriteLine();
        Console.Write("Нажми Enter, чтобы закрыть...");
        Console.ReadLine();
    }

    private static string RequireFile(string input)
    {
        string path = Path.GetFullPath(input);
        if (!File.Exists(path))
            throw new DecodeError($"file not found: {input}");
        return path;
    }

    private static string Expect(string[] args, ref int i, string opt)
    {
        if (i + 1 >= args.Length)
            throw new DecodeError($"option {opt} expects a value.");
        return args[++i];
    }

    private static void PrintUsage()
    {
        Console.WriteLine($"""
            Arq Decode {Version} - .NET assembly decompiler & reverse engineering suite (Windows)

            USAGE
              arqdecode <command> [options]

            COMMANDS
              decompile <file> [--type <name>] [-o <out>] [--project] [--il]
                                                             Decompile .NET to C# (or CIL / IL)
              disasm <file> [-s <sect>] [-n N] [--full]       Disassemble a native x86/x64 binary
              code <file> [-e <script>] [-o <out>]           Recover code/structure from Python (.exe) or Rust (.exe)
              extract <file> [-o <dir>]                      Unpack all PyInstaller & PYZ members
              lang <file>                                    Detect language/toolchain
              info <file>                                    Show metadata (.NET or native PE)
              hash <file>                                    Show MD5, SHA-256, Imphash & entropy
              report <file> [-o <out.json>]                   Write a local JSON analysis report
              list <file> [--all]                            List exact reflection type names
              repl                                           Interactive menu / Explorer picker
              help | version

            DECOMPILE OPTIONS
              -o, --output <path>   Write to a file (single-file mode) or a
                                    directory (with --project). Default: stdout.
              -p, --project         Reconstruct a full Visual Studio project
                                    (.csproj + all source files) in the output dir.
              --il                  Disassemble to Common Intermediate Language (CIL/IL).
              --type <name>         Select one exact, case-sensitive reflection definition name.
                                    Nested: Namespace.Outer+Inner; generic: Namespace.Type`1.
                                    Incompatible with --project. Output file must be new.

            EXAMPLES
              arqdecode info app.dll
              arqdecode decompile app.dll -o app.cs
              arqdecode decompile app.dll --il -o app.il
              arqdecode list app.dll
              arqdecode decompile app.dll --type 'Example.Outer+Inner' --il
              arqdecode decompile app.exe --project -o ./app-src
              arqdecode hash native.exe
              arqdecode report app.dll -o app-report.json
              arqdecode disasm native.exe -n 100
              arqdecode lang Arq_Auditor.exe
              arqdecode code Arq_Auditor.exe -o auditor_code.py
              arqdecode extract Arq_Auditor.exe -o ./unpacked
            """);
    }
}

internal sealed class DecodeError(string message) : Exception(message);
