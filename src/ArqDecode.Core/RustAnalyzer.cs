using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.RegularExpressions;

namespace ArqDecode.Core;

/// <summary>Information about a detected Rust dependency/crate.</summary>
public sealed record RustCrate(string Name, string Version, string Source);

/// <summary>Information about a detected panic/assertion point in the binary.</summary>
public sealed record RustPanicPoint(string File, string Message, string Context);

/// <summary>Results of analyzing a Rust PE binary.</summary>
public sealed record RustAnalysisResult(
    string BinaryName,
    string? RustcCommit,
    string? PdbName,
    IReadOnlyList<RustCrate> Crates,
    IReadOnlyList<string> SourceFiles,
    IReadOnlyList<string> DemangledSymbols,
    IReadOnlyList<RustPanicPoint> PanicPoints,
    IReadOnlyList<string> ExtractedStrings,
    string ReconstructedCode);

/// <summary>
/// Rust binary analyzer: demangles symbols, extracts crate dependencies,
/// reconstructs source file and module hierarchies, and uncovers panic/assertion points.
/// </summary>
public static class RustAnalyzer
{
    private static readonly Regex RsPathRegex = new(
        @"([A-Za-z0-9_.\-\\/]+\.rs)",
        RegexOptions.Compiled);

    private static readonly Regex CargoCrateRegex = new(
        @"[\\/]([a-zA-Z0-9_\-]+)-([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9_.\-]*)[\\/]src[\\/]",
        RegexOptions.Compiled);

    private static readonly Regex RustcCommitRegex = new(
        @"/rustc/([0-9a-fA-F]{40})/",
        RegexOptions.Compiled);

    private static readonly Regex LegacySymbolRegex = new(
        @"_?_ZN[0-9a-zA-Z_$]+E",
        RegexOptions.Compiled);

    private static readonly Regex V0SymbolRegex = new(
        @"_?_R[0-9a-zA-Z_$]+",
        RegexOptions.Compiled);

    /// <summary>Fast check if binary has Rust indicators.</summary>
    public static bool LooksLikeRust(string path)
    {
        try
        {
            using var fs = File.OpenRead(path);
            byte[] buf = new byte[Math.Min(fs.Length, 4 * 1024 * 1024)];
            int read = fs.Read(buf, 0, buf.Length);
            string head = Encoding.ASCII.GetString(buf, 0, read);
            return head.Contains("rustc") || head.Contains("cargo") ||
                   head.Contains("/rust/") || head.Contains("RUST_BACKTRACE");
        }
        catch { return false; }
    }

    /// <summary>Perform full structural analysis of a Rust binary.</summary>
    public static RustAnalysisResult Analyze(string path)
    {
        Decompiler.RequireFile(path);
        string fileName = Path.GetFileName(path);

        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);

        // Read all headers and section bytes
        var headers = pe.PEHeaders;
        var rdataSec = headers.SectionHeaders.FirstOrDefault(s => s.Name == ".rdata" || s.Name.StartsWith(".rdata"));
        var dataSec = headers.SectionHeaders.FirstOrDefault(s => s.Name == ".data" || s.Name.StartsWith(".data"));

        // Scan buffer (up to 32MB from .rdata and head/tail)
        byte[] scanBytes = ExtractScanBuffer(fs, headers, rdataSec, dataSec);
        string scanAscii = Encoding.ASCII.GetString(scanBytes);
        string scanUtf8 = Encoding.UTF8.GetString(scanBytes);

        // 1. Rustc commit & PDB name
        string? rustcCommit = null;
        var commitMatch = RustcCommitRegex.Match(scanAscii);
        if (commitMatch.Success)
            rustcCommit = commitMatch.Groups[1].Value;

        string? pdbName = null;
        var cvMatch = Regex.Match(scanAscii, @"([a-zA-Z0-9_\-]+\.pdb)", RegexOptions.IgnoreCase);
        if (cvMatch.Success)
            pdbName = cvMatch.Groups[1].Value;

        // 2. Extract .rs paths & Crates
        var rawPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in RsPathRegex.Matches(scanAscii))
        {
            string p = m.Value.Trim('"', '\'', ' ', '\0', '\r', '\n');
            if (p.Length > 3 && p.EndsWith(".rs", StringComparison.OrdinalIgnoreCase))
                rawPaths.Add(p);
        }

        var cratesDict = new Dictionary<string, RustCrate>(StringComparer.OrdinalIgnoreCase);
        var sourceFiles = new List<string>();

        foreach (string raw in rawPaths)
        {
            var crateMatch = CargoCrateRegex.Match(raw);
            if (crateMatch.Success)
            {
                string cName = crateMatch.Groups[1].Value;
                string cVer = crateMatch.Groups[2].Value;
                if (!cratesDict.ContainsKey(cName))
                    cratesDict[cName] = new RustCrate(cName, cVer, "crates.io");

                // Clean relative path inside crate
                int idx = raw.IndexOf(@"src\", StringComparison.OrdinalIgnoreCase);
                if (idx < 0) idx = raw.IndexOf(@"src/", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    string sub = raw[idx..].Replace('\\', '/');
                    sourceFiles.Add($"{cName}/{sub}");
                }
            }
            else if (raw.Contains("/rustc/"))
            {
                int idx = raw.IndexOf("library", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    string sub = raw[idx..].Replace('\\', '/');
                    sourceFiles.Add($"std::{sub}");
                }
            }
            else
            {
                // Root application source files
                string cleaned = raw.Replace('\\', '/');
                if (cleaned.StartsWith("./")) cleaned = cleaned[2..];
                sourceFiles.Add(cleaned);
            }
        }

        sourceFiles = sourceFiles.Distinct().OrderBy(f => f).ToList();
        var crates = cratesDict.Values.OrderBy(c => c.Name).ToList();

        // 3. Demangle symbols
        var demangledList = new List<string>();
        var seenSymbols = new HashSet<string>(StringComparer.Ordinal);

        foreach (Match m in LegacySymbolRegex.Matches(scanAscii))
        {
            if (seenSymbols.Add(m.Value))
            {
                string demangled = RustDemangler.DemangleLegacy(m.Value);
                if (!string.IsNullOrEmpty(demangled) && demangled != m.Value)
                    demangledList.Add(demangled);
            }
        }

        foreach (Match m in V0SymbolRegex.Matches(scanAscii))
        {
            if (seenSymbols.Add(m.Value))
            {
                string demangled = RustDemangler.DemangleV0(m.Value);
                if (!string.IsNullOrEmpty(demangled) && demangled != m.Value)
                    demangledList.Add(demangled);
            }
        }

        demangledList = demangledList.Distinct().OrderBy(s => s).ToList();

        // 4. Extract Panic & Assertion messages
        var panicPoints = ExtractPanicPoints(scanUtf8, sourceFiles);

        // 5. Extract Meaningful Strings
        var strings = ExtractMeaningfulStrings(scanBytes);

        // 6. Generate Reconstructed Rust Code
        string reconstructedCode = GenerateRustCode(
            fileName, rustcCommit, pdbName, crates, sourceFiles, demangledList, panicPoints, strings);

        return new RustAnalysisResult(
            fileName,
            rustcCommit,
            pdbName,
            crates,
            sourceFiles,
            demangledList,
            panicPoints,
            strings,
            reconstructedCode);
    }

    private static byte[] ExtractScanBuffer(
        FileStream fs,
        PEHeaders headers,
        SectionHeader rdata,
        SectionHeader data)
    {
        var chunks = new List<byte[]>();

        void ReadRange(long offset, int length)
        {
            if (offset < 0 || offset >= fs.Length || length <= 0) return;
            int toRead = (int)Math.Min(length, fs.Length - offset);
            byte[] buf = new byte[toRead];
            fs.Seek(offset, SeekOrigin.Begin);
            fs.ReadExactly(buf, 0, toRead);
            chunks.Add(buf);
        }

        // PE headers & debug info (first 64KB)
        ReadRange(0, 64 * 1024);

        // .rdata section (where Rust strings, panic info, and constants reside)
        if (rdata.SizeOfRawData > 0)
            ReadRange(rdata.PointerToRawData, Math.Min((int)rdata.SizeOfRawData, 24 * 1024 * 1024));

        // .data section
        if (data.SizeOfRawData > 0)
            ReadRange(data.PointerToRawData, Math.Min((int)data.SizeOfRawData, 4 * 1024 * 1024));

        int total = chunks.Sum(c => c.Length);
        byte[] combined = new byte[total];
        int pos = 0;
        foreach (var c in chunks)
        {
            Buffer.BlockCopy(c, 0, combined, pos, c.Length);
            pos += c.Length;
        }
        return combined;
    }

    private static IReadOnlyList<RustPanicPoint> ExtractPanicPoints(string text, IReadOnlyList<string> knownFiles)
    {
        var list = new List<RustPanicPoint>();
        var panicRegex = new Regex(
            @"(assertion failed:[^\r\n\0""]{3,120}|called `Option::unwrap\(\)`[^\r\n\0""]{0,100}|called `Result::unwrap\(\)`[^\r\n\0""]{0,100}|internal error:[^\r\n\0""]{3,100}|capacity overflow|attempt to divide by zero|attempt to add with overflow|index out of bounds[^\r\n\0""]{0,80})",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        var matches = panicRegex.Matches(text);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (Match m in matches)
        {
            string msg = m.Value.Trim();
            if (msg.Length < 6 || !seen.Add(msg)) continue;

            // Attempt to find nearby file reference in text within 200 chars
            int start = Math.Max(0, m.Index - 200);
            int len = Math.Min(text.Length - start, 400);
            string snippet = text.Substring(start, len);

            string file = "(unknown location)";
            foreach (var kf in knownFiles)
            {
                string baseName = Path.GetFileName(kf);
                if (snippet.Contains(baseName))
                {
                    file = kf;
                    break;
                }
            }

            list.Add(new RustPanicPoint(file, msg, snippet.Replace("\r", " ").Replace("\n", " ").Trim()));
        }

        return list;
    }

    private static IReadOnlyList<string> ExtractMeaningfulStrings(byte[] data)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int start = -1;

        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            bool isPrintable = b >= 32 && b <= 126;

            if (isPrintable)
            {
                if (start < 0) start = i;
            }
            else
            {
                if (start >= 0)
                {
                    int len = i - start;
                    if (len >= 6 && len <= 200)
                    {
                        string s = Encoding.ASCII.GetString(data, start, len).Trim();
                        if (IsValidString(s) && seen.Add(s))
                            list.Add(s);
                    }
                    start = -1;
                }
            }
        }

        return list.Take(500).ToList();
    }

    private static bool IsValidString(string s)
    {
        if (s.Length < 6) return false;
        if (s.StartsWith(".rdata") || s.StartsWith(".data") || s.StartsWith(".pdata") || s.StartsWith(".reloc")) return false;
        if (s.StartsWith("!This program cannot be run") || s.StartsWith("PADDINGXX")) return false;
        if (s.Count(c => c == 'f') > 4) return false; // "ffffff."
        if (s.All(c => char.IsUpper(c) || c == '_' || c == '[' || c == ']' || c == '^' || c == '\\' || c == '$' || c == '#')) return false; // stack frame patterns
        return s.Any(char.IsLetter) && s.Count(char.IsLetterOrDigit) >= s.Length * 2 / 3;
    }

    private static string GenerateRustCode(
        string binaryName,
        string? rustcCommit,
        string? pdbName,
        IReadOnlyList<RustCrate> crates,
        IReadOnlyList<string> sourceFiles,
        IReadOnlyList<string> demangledSymbols,
        IReadOnlyList<RustPanicPoint> panicPoints,
        IReadOnlyList<string> strings)
    {
        var sb = new StringBuilder();
        sb.AppendLine("// " + new string('=', 77));
        sb.AppendLine($"// 🦀 RECONSTRUCTED RUST STRUCTURE & CRATE INTERFACE");
        sb.AppendLine($"// Binary   : {binaryName}");
        if (rustcCommit is not null)
            sb.AppendLine($"// Compiler : rustc {rustcCommit} (LLVM / Windows PE)");
        if (pdbName is not null)
            sb.AppendLine($"// Debug PDB: {pdbName}");
        sb.AppendLine($"// Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss} via Arq Decode");
        sb.AppendLine("// " + new string('=', 77));
        sb.AppendLine();

        // 1. Dependencies & Crates
        sb.AppendLine("// " + new string('-', 77));
        sb.AppendLine($"// 📦 DETECTED CRATES & DEPENDENCIES ({crates.Count})");
        sb.AppendLine("// " + new string('-', 77));
        if (crates.Count > 0)
        {
            foreach (var c in crates)
            {
                sb.AppendLine($"// • {c.Name,-30} v{c.Version}");
            }
            sb.AppendLine();
            sb.AppendLine("// Reconstructed Cargo.toml snippet:");
            sb.AppendLine("[dependencies]");
            foreach (var c in crates)
            {
                sb.AppendLine($"{c.Name} = \"{c.Version}\"");
            }
        }
        else
        {
            sb.AppendLine("// No external cargo dependencies detected (statically compiled / standalone)");
        }
        sb.AppendLine();

        // 2. Module & Source Tree
        sb.AppendLine("// " + new string('-', 77));
        sb.AppendLine($"// 📂 RECONSTRUCTED MODULES & SOURCE HIERARCHY ({sourceFiles.Count} files)");
        sb.AppendLine("// " + new string('-', 77));

        var appFiles = sourceFiles.Where(f => !f.StartsWith("std::")).ToList();
        if (appFiles.Count > 0)
        {
            // Build tree representation
            var rootModules = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in appFiles)
            {
                int slash = f.IndexOf('/');
                if (slash > 0)
                {
                    string top = f[..slash];
                    string rest = f[(slash + 1)..];
                    if (!rootModules.ContainsKey(top)) rootModules[top] = new();
                    rootModules[top].Add(rest);
                }
                else
                {
                    if (!rootModules.ContainsKey("crate")) rootModules["crate"] = new();
                    rootModules["crate"].Add(f);
                }
            }

            foreach (var (modName, files) in rootModules)
            {
                sb.AppendLine($"pub mod {SanitizeIdent(modName)} {{");
                foreach (var file in files)
                {
                    string innerMod = Path.GetFileNameWithoutExtension(file);
                    if (innerMod == "mod" || innerMod == "lib")
                        sb.AppendLine($"    // Source file: {file}");
                    else
                        sb.AppendLine($"    pub mod {SanitizeIdent(innerMod)}; // {file}");
                }
                sb.AppendLine("}");
                sb.AppendLine();
            }
        }

        // 3. Demangled Functions & Symbols
        sb.AppendLine("// " + new string('-', 77));
        sb.AppendLine($"// 🏷️ DEMANGLED FUNCTIONS & SYMBOLS ({demangledSymbols.Count})");
        sb.AppendLine("// " + new string('-', 77));
        if (demangledSymbols.Count > 0)
        {
            foreach (var sym in demangledSymbols)
            {
                sb.AppendLine($"pub fn {sym}();");
            }
        }
        else
        {
            sb.AppendLine("// Symbols are stripped in this binary release build.");
            sb.AppendLine("// (Symbol names can be identified from panic points and modules above)");
        }
        sb.AppendLine();

        // 4. Assertions & Panic points
        sb.AppendLine("// " + new string('-', 77));
        sb.AppendLine($"// ⚠️ RECOVERED PANIC LOCATIONS & ASSERTIONS ({panicPoints.Count})");
        sb.AppendLine("// " + new string('-', 77));
        if (panicPoints.Count > 0)
        {
            foreach (var p in panicPoints)
            {
                sb.AppendLine($"// In file: {p.File}");
                sb.AppendLine($"// Message: {p.Message}");
                sb.AppendLine($"assert!(/* {p.Message} */);");
                sb.AppendLine();
            }
        }
        else
        {
            sb.AppendLine("// No standard panic strings recovered.");
        }
        sb.AppendLine();

        // 5. Sample String Literals
        sb.AppendLine("// " + new string('-', 77));
        sb.AppendLine($"// 💬 EMBEDDED STRING LITERALS (SAMPLE OF {strings.Count})");
        sb.AppendLine("// " + new string('-', 77));
        int strIdx = 0;
        foreach (var s in strings.Take(50))
        {
            string esc = s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", " ");
            sb.AppendLine($"pub const STR_{strIdx++}: &str = \"{esc}\";");
        }

        return sb.ToString();
    }

    private static string SanitizeIdent(string raw)
    {
        var sb = new StringBuilder();
        foreach (char c in raw)
        {
            if (char.IsLetterOrDigit(c) || c == '_')
                sb.Append(c);
            else
                sb.Append('_');
        }
        string res = sb.ToString();
        if (string.IsNullOrEmpty(res) || char.IsDigit(res[0]))
            res = "_" + res;
        return res;
    }
}

/// <summary>
/// Rust symbol demangler supporting Itanium-like legacy (_ZN...) and v0 (_R...).
/// </summary>
public static class RustDemangler
{
    private static readonly Dictionary<string, string> LegacySubstitutions = new()
    {
        ["$SP$"] = "@",
        ["$BP$"] = "*",
        ["$RF$"] = "&",
        ["$LT$"] = "<",
        ["$GT$"] = ">",
        ["$LP$"] = "(",
        ["$RP$"] = ")",
        ["$C$"]  = ", ",
        ["$u20$"] = " ",
        ["$u7e$"] = "~",
        ["$u22$"] = "\"",
        ["$u27$"] = "'",
        ["$u2b$"] = "+",
        ["$u3b$"] = ";",
        ["$u5b$"] = "[",
        ["$u5d$"] = "]",
        ["$u7b$"] = "{",
        ["$u7d$"] = "}",
        [".."]    = "::",
    };

    /// <summary>Demangle a Rust symbol if possible; returns original on failure.</summary>
    public static string Demangle(string symbol)
    {
        if (string.IsNullOrWhiteSpace(symbol)) return symbol;
        if (symbol.StartsWith("_ZN") || symbol.StartsWith("ZN"))
            return DemangleLegacy(symbol);
        if (symbol.StartsWith("_R") || symbol.StartsWith("R"))
            return DemangleV0(symbol);
        return symbol;
    }

    /// <summary>Demangles legacy _ZN symbol (e.g. _ZN7mycrate3foo17h1234567890abcdefE).</summary>
    public static string DemangleLegacy(string mangled)
    {
        try
        {
            int i = mangled.StartsWith("_ZN") ? 3 : (mangled.StartsWith("ZN") ? 2 : -1);
            if (i < 0) return mangled;

            var parts = new List<string>();
            while (i < mangled.Length)
            {
                if (mangled[i] == 'E') break;

                // Read digit count
                int startNum = i;
                while (i < mangled.Length && char.IsDigit(mangled[i]))
                    i++;

                if (i == startNum) break; // Not a digit
                int len = int.Parse(mangled.Substring(startNum, i - startNum));

                if (i + len > mangled.Length) break;
                string part = mangled.Substring(i, len);
                i += len;

                // Check for trailing hash: 17h[16 hex chars]
                if (part.Length == 17 && part.StartsWith("17h"))
                {
                    // Skip internal compiler hash
                    continue;
                }

                // Apply substitutions
                foreach (var (k, v) in LegacySubstitutions)
                {
                    if (part.Contains(k))
                        part = part.Replace(k, v);
                }

                parts.Add(part);
            }

            return parts.Count > 0 ? string.Join("::", parts) : mangled;
        }
        catch { return mangled; }
    }

    /// <summary>Demangles v0 symbol (_R...).</summary>
    public static string DemangleV0(string mangled)
    {
        try
        {
            int i = mangled.StartsWith("_R") ? 2 : (mangled.StartsWith("R") ? 1 : 0);
            if (i >= mangled.Length) return mangled;

            // Simplified v0 parser: extracts identifier chunks
            var parts = new List<string>();
            while (i < mangled.Length)
            {
                char c = mangled[i];
                if (c is 'C' or 'M' or 'N' or 'v') { i++; continue; }

                if (char.IsDigit(c))
                {
                    int startNum = i;
                    while (i < mangled.Length && char.IsDigit(mangled[i])) i++;
                    int len = int.Parse(mangled.Substring(startNum, i - startNum));
                    if (i + len <= mangled.Length)
                    {
                        string id = mangled.Substring(i, len);
                        i += len;
                        if (!id.StartsWith("h") || id.Length != 17) // skip disambiguator
                            parts.Add(id);
                        continue;
                    }
                }
                i++;
            }

            return parts.Count > 0 ? string.Join("::", parts) : mangled;
        }
        catch { return mangled; }
    }
}
