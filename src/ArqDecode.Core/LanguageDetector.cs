using System.Text;

namespace ArqDecode.Core;

/// <summary>What toolchain/language a binary was built with, plus the evidence for it.</summary>
public sealed record LanguageResult(
    string Language,
    string Detail,
    bool CanExtractCode,
    IReadOnlyList<string> Evidence);

/// <summary>
/// Heuristic language/packer detector for PE files. Scans for well-known byte
/// signatures and import/section names. Pure C#, no external tools.
/// </summary>
public static class LanguageDetector
{
    public static LanguageResult Detect(string path)
    {
        Decompiler.RequireFile(path);

        if (Decompiler.IsManaged(path))
        {
            var info = Decompiler.GetInfo(path);
            return new LanguageResult(".NET", $"managed assembly, {info.TargetFramework}", true,
                ["CLR header present (managed PE)"]);
        }

        return Detect(NativeModule.Load(path));
    }

    /// <summary>Detects native toolchains using an already analysed PE, without hashing it again.</summary>
    public static LanguageResult Detect(NativeModule native)
    {
        ArgumentNullException.ThrowIfNull(native);
        string path = native.Path;
        byte[] data = ReadScanBuffer(path);
        var ev = new List<string>();

        // --- Python packers (code is genuinely extractable) ---
        if (PyInstallerArchive.Looks(path) ||
            Contains(data, "MEI\u000c\u000b\n\u000b\u000e") ||
            ContainsAscii(data, "pyi-runtime-tmpdir") ||
            ContainsAscii(data, "_MEIPASS") ||
            ContainsAscii(data, "PyInstaller"))
        {
            ev.Add("PyInstaller CArchive cookie / _MEIPASS markers");
            string ver = PyVersionHint(data);
            return new LanguageResult("Python", $"PyInstaller-packed{ver}", true, ev);
        }
        if (ContainsAscii(data, "PYTHONSCRIPT") || (ContainsAscii(data, "python") && ContainsAscii(data, "py2exe")))
        {
            ev.Add("py2exe PYTHONSCRIPT resource");
            return new LanguageResult("Python", "py2exe-packed", true, ev);
        }
        if (ContainsAscii(data, "library.zip") && ImportsAny(native, "python"))
        {
            ev.Add("cx_Freeze library.zip");
            return new LanguageResult("Python", "cx_Freeze-packed", true, ev);
        }
        if (ContainsAscii(data, "Nuitka") || ContainsAscii(data, "__nuitka"))
        {
            ev.Add("Nuitka markers");
            return new LanguageResult("Python", "Nuitka-compiled (to C — source not recoverable)", false, ev);
        }

        // --- Go ---
        if (native.Sections.Any(s => s.Name is ".gopclntab" or ".go.buildinfo") ||
            ContainsAscii(data, "Go build ID:") || ContainsAscii(data, "runtime.gopanic"))
        {
            ev.Add("Go pclntab / build ID / runtime symbols");
            return new LanguageResult("Go", "Go binary (statically linked; not decompilable to source)", false, ev);
        }

        // --- Rust ---
        if (RustAnalyzer.LooksLikeRust(path) ||
            ContainsAscii(data, "rustc") || ContainsAscii(data, "cargo") ||
            ContainsAscii(data, "/rust/") || ContainsAscii(data, "RUST_BACKTRACE"))
        {
            ev.Add("rustc/cargo strings");
            return new LanguageResult("Rust", "Rust binary", true, ev);
        }

        // --- Delphi / Pascal ---
        if (native.Sections.Any(s => s.Name == "CODE") && native.Sections.Any(s => s.Name == "DATA") ||
            ContainsAscii(data, "Borland") || ContainsAscii(data, "Embarcadero") || ContainsAscii(data, "Delphi"))
        {
            ev.Add("Delphi/Borland CODE+DATA sections");
            return new LanguageResult("Delphi/Pascal", "Delphi/C++Builder binary", false, ev);
        }

        // --- Installers / self-extractors ---
        if (ContainsAscii(data, "Nullsoft") || ContainsAscii(data, "NullsoftInst"))
        { ev.Add("Nullsoft NSIS"); return new LanguageResult("Installer", "NSIS installer", false, ev); }
        if (ContainsAscii(data, "Inno Setup") || ContainsAscii(data, "JR.Inno.Setup"))
        { ev.Add("Inno Setup"); return new LanguageResult("Installer", "Inno Setup installer", false, ev); }

        // --- Electron / Node ---
        if (ContainsAscii(data, "electron.asar") || ContainsAscii(data, "app.asar"))
        { ev.Add("Electron asar bundle"); return new LanguageResult("JavaScript", "Electron app (see app.asar)", false, ev); }

        // --- UPX packing (orthogonal, note it) ---
        bool upx = native.Sections.Any(s => s.Name.StartsWith("UPX")) || ContainsAscii(data, "UPX!");

        // --- native C/C++ toolchain guess from imports ---
        string cxx;
        var cev = new List<string>();
        if (ImportsAny(native, "msvcrt", "vcruntime", "msvcp", "api-ms-win-crt"))
        { cxx = "C/C++ (MSVC runtime)"; cev.Add("MSVC CRT imports"); }
        else if (ImportsAny(native, "libgcc", "libstdc++", "mingw"))
        { cxx = "C/C++ (MinGW/GCC)"; cev.Add("MinGW/GCC imports"); }
        else
        { cxx = "C/C++ (or unknown native)"; cev.Add("no managed/interp markers; generic native PE"); }

        if (upx) cev.Add("UPX-packed (unpack first for accurate analysis)");
        return new LanguageResult(cxx.StartsWith("C/C++") ? "C/C++" : cxx, cxx, false, cev);
    }

    /// <summary>
    /// Reads a memory-safe scan buffer. For large files (&gt;32MB), reads head and tail
    /// where PE headers, section strings, and overlay cookies reside.
    /// </summary>
    private static byte[] ReadScanBuffer(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        long len = fs.Length;
        const int maxScanSize = 32 * 1024 * 1024;
        if (len <= maxScanSize)
        {
            byte[] all = new byte[len];
            fs.ReadExactly(all);
            return all;
        }

        const int headSize = 16 * 1024 * 1024;
        const int tailSize = 1 * 1024 * 1024;
        byte[] buffer = new byte[headSize + tailSize];
        fs.Seek(0, SeekOrigin.Begin);
        fs.ReadExactly(buffer, 0, headSize);
        fs.Seek(len - tailSize, SeekOrigin.Begin);
        fs.ReadExactly(buffer, headSize, tailSize);
        return buffer;
    }

    private static string PyVersionHint(byte[] data)
    {
        // PyInstaller ships pythonXY.dll and references "python3x" strings.
        foreach (var v in new[] { "313", "312", "311", "310", "39", "38", "37", "36" })
        {
            if (ContainsAscii(data, $"python{v}.dll"))
                return $" (Python {v[0]}.{v[1..]})";
        }
        return "";
    }

    private static bool ImportsAny(NativeModule m, params string[] needles) =>
        m.Imports.Any(d => needles.Any(n => d.DllName.Contains(n, StringComparison.OrdinalIgnoreCase)));

    private static bool ContainsAscii(byte[] hay, string needle) =>
        Contains(hay, needle);

    /// <summary>Vectorized byte search using MemoryExtensions.IndexOf.</summary>
    private static bool Contains(byte[] hay, string needle)
    {
        byte[] n = Encoding.ASCII.GetBytes(needle);
        if (n.Length == 0 || hay.Length < n.Length) return false;
        return hay.AsSpan().IndexOf(n) >= 0;
    }
}
