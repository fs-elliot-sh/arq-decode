using System.Diagnostics;
using System.Text;

namespace ArqDecode.Core;

/// <summary>Outcome of trying to turn an extracted .pyc back into readable code.</summary>
public sealed record CodeRecovery(
    string Kind,        // "source", "disasm", or "raw"
    string Title,
    string Text);

/// <summary>
/// Best-effort recovery of readable code from a PyInstaller entry.
///
/// Layer 1 (always): the marshalled bytecode is extracted; we surface the strings,
///   names and constants we can read straight out of it.
/// Layer 2 (if a compatible Python is on the machine): shell out to `python -m dis`
///   / a decompiler to produce a real disassembly or source listing.
///
/// True .pyc-to-.py decompilation needs an external decompiler (uncompyle6/decompyle3/
/// pycdc) that matches the target Python version; when present we use it, otherwise we
/// fall back to version-matched bytecode disassembly, which still reveals control flow,
/// calls and literals.
/// </summary>
public static class PythonCodeRecovery
{
    /// <summary>Find a python.exe on the machine, preferring one matching <paramref name="wantVersion"/> (e.g. 312).</summary>
    public static string? FindPython(int wantVersion = 0)
    {
        var candidates = new List<string>();

        // Common Windows install locations.
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string programs = Path.Combine(local, "Programs", "Python");
        if (Directory.Exists(programs))
            foreach (var dir in Directory.GetDirectories(programs, "Python*"))
                candidates.Add(Path.Combine(dir, "python.exe"));

        for (int v = 15; v >= 6; v--)
        {
            candidates.Add($@"C:\Python3{v}\python.exe");
            candidates.Add(Path.Combine(local, "Programs", "Python", $"Python3{v}", "python.exe"));
        }
        candidates.Add("python"); // PATH fallback

        // Prefer an exact version match if we know the target version.
        if (wantVersion > 0)
        {
            string tag = $"Python{wantVersion}";
            var match = candidates.FirstOrDefault(c => c.Contains(tag, StringComparison.OrdinalIgnoreCase) && File.Exists(c));
            if (match is not null) return match;
        }
        return candidates.FirstOrDefault(c => c == "python" || File.Exists(c));
    }

    /// <summary>
    /// Recover code for one entry. Recovery ladder, best first:
    ///   0. pycdc (Decompyle++) — real .py source, needs no Python, handles 3.12+.
    ///   1. decompyle3 via a matching python.exe — real source (Python ≤3.8 only).
    ///   2. version-matched `dis.dis` bytecode listing — always works if Python is present.
    ///   3. raw printable-string dump from the marshalled bytes — last resort.
    /// </summary>
    public static CodeRecovery Recover(PyInstallerArchive archive, PyEntry entry, string? pythonExe)
    {
        byte[] pyc = archive.ToPyc(entry);
        int headerLen = archive.PythonVersion >= 307 ? 16 : 12;
        string? tempRoot = null;
        try
        {
            tempRoot = Directory.CreateTempSubdirectory("arqdecode_").FullName;
            string helperDirectory = Directory.CreateDirectory(Path.Combine(tempRoot, "helper")).FullName;
            string dataDirectory = Directory.CreateDirectory(Path.Combine(tempRoot, "data")).FullName;
            string tmpPyc = Path.Combine(dataDirectory, "code.pyc");
            string tmpHelper = Path.Combine(helperDirectory, "recover.py");
            File.WriteAllBytes(tmpPyc, pyc);

            // Layer 0: pycdc — bundled native decompiler. No Python required and it
            // supports modern bytecode (incl. 3.12), so it's our preferred path.
            string? pycdc = FindPycdc();
            if (pycdc is not null)
            {
                string src = RunPycdc(pycdc, tmpPyc);
                if (LooksLikeSource(src))
                    return new CodeRecovery("source", entry.Name,
                        $"# Decompiled source of {entry.Name} (Python {archive.PythonVersionText}) — via Decompyle++ (pycdc).\r\n" +
                        "# Reconstructed source: a few try/with/loop constructs may be approximate.\r\n\r\n" + src);
            }

            // No Python (and pycdc failed/absent) -> what we can read straight from the bytes.
            if (pythonExe is null)
                return new CodeRecovery("raw", entry.Name, RawSummary(entry, pyc));

            File.WriteAllText(tmpHelper, HelperScript, new UTF8Encoding(false));
            var (kind, output) = RunHelper(pythonExe, tmpHelper, tmpPyc, headerLen);

            if (kind == "source" && output.Trim().Length > 0)
                return new CodeRecovery("source", entry.Name,
                    $"# Decompiled source of {entry.Name} (Python {archive.PythonVersionText})\r\n\r\n" + output);

            if (kind == "disasm" && output.Trim().Length > 0)
                return new CodeRecovery("disasm", entry.Name,
                    $"# Bytecode disassembly of {entry.Name} (Python {archive.PythonVersionText})\r\n" +
                    "# No source decompiler was available for this version, so this is the\r\n" +
                    "# version-matched bytecode: it shows imports, calls, literals and flow.\r\n\r\n" +
                    output);

            // Helper ran but produced nothing usable -> raw.
            return new CodeRecovery("raw", entry.Name,
                RawSummary(entry, pyc) + (output.Length > 0 ? $"\r\n# (helper: {output.Trim()})" : ""));
        }
        catch (Exception ex)
        {
            return new CodeRecovery("raw", entry.Name,
                RawSummary(entry, pyc) + $"\r\n# (recovery error: {ex.Message})");
        }
        finally
        {
            SafeDeleteDirectory(tempRoot);
        }
    }

    public static string DecompilePyc(byte[] pyc, TimeSpan? timeout = null)
    {
        string? tempRoot = null;
        try
        {
            string? pycdc = FindPycdc();
            if (pycdc is null) return "";
            tempRoot = Directory.CreateTempSubdirectory("arqdecode_").FullName;
            string dataDirectory = Directory.CreateDirectory(Path.Combine(tempRoot, "data")).FullName;
            string pycPath = Path.Combine(dataDirectory, "code.pyc");
            File.WriteAllBytes(pycPath, pyc);
            string output = RunPycdc(pycdc, pycPath, timeout);
            return string.IsNullOrWhiteSpace(output) ? "" : output;
        }
        catch { return ""; }
        finally
        {
            SafeDeleteDirectory(tempRoot);
        }
    }

    private static void SafeDeleteDirectory(string? path)
    {
        if (path is null) return;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                Directory.Delete(path, recursive: true);
                return;
            }
            catch (DirectoryNotFoundException) { return; }
            catch
            {
                if (attempt < 2) Thread.Sleep(25 * (attempt + 1));
            }
        }
    }

    /// <summary>Locate the bundled pycdc.exe (in dist, tools/bin, next to the app), or one on PATH.</summary>
    public static string? FindPycdc()
    {
        var candidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "pycdc.exe"),
            Path.Combine(AppContext.BaseDirectory, "tools", "bin", "pycdc.exe"),
            Path.Combine(AppContext.BaseDirectory, "tools", "pycdc.exe"),
        };

        // Dev fallback: search upwards across project folders (dist\pycdc.exe, tools\bin\pycdc.exe)
        try
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null)
            {
                candidates.Add(Path.Combine(dir.FullName, "dist", "pycdc.exe"));
                candidates.Add(Path.Combine(dir.FullName, "tools", "bin", "pycdc.exe"));
                candidates.Add(Path.Combine(dir.FullName, "tools", "pycdc.exe"));
                dir = dir.Parent;
            }
        }
        catch { }

        // PATH search: check if pycdc.exe actually exists in any PATH directory
        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrEmpty(pathEnv))
        {
            foreach (var part in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    string p1 = Path.Combine(part.Trim(), "pycdc.exe");
                    if (File.Exists(p1)) candidates.Add(p1);
                    string p2 = Path.Combine(part.Trim(), "pycdc");
                    if (File.Exists(p2)) candidates.Add(p2);
                }
                catch { }
            }
        }

        foreach (var c in candidates)
        {
            if (File.Exists(c)) return Path.GetFullPath(c);
        }

        return null;
    }

    /// <summary>Run pycdc on a .pyc and return its stdout (reconstructed source).</summary>
    private static string RunPycdc(string pycdcExe, string pycPath, TimeSpan? timeout = null)
    {
        var psi = new ProcessStartInfo
        {
            FileName = pycdcExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(pycPath);
        try
        {
            var result = ExternalProcessRunner.RunAsync(psi, timeout ?? TimeSpan.FromSeconds(60))
                .GetAwaiter().GetResult();
            return result.TimedOut || result.OutputTruncated ? "" : result.StandardOutput;
        }
        catch { return ""; }
    }

    /// <summary>True if pycdc produced usable source rather than an empty/error stub.</summary>
    private static bool LooksLikeSource(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        // pycdc emits a banner even on failure; require real code lines beyond it.
        int codeLines = 0;
        foreach (var raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            codeLines++;
        }
        return codeLines >= 3;
    }

    /// <summary>Run the embedded helper: `python helper.py &lt;pyc&gt; &lt;headerLen&gt;`. First stdout line is the kind.</summary>
    private static (string kind, string output) RunHelper(string pythonExe, string helper, string pycPath, int headerLen)
    {
        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            WorkingDirectory = Path.GetDirectoryName(helper)!,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-I");
        psi.ArgumentList.Add("-X");
        psi.ArgumentList.Add("utf8");
        psi.ArgumentList.Add(helper);
        psi.ArgumentList.Add(pycPath);
        psi.ArgumentList.Add(headerLen.ToString());

        var result = ExternalProcessRunner.RunAsync(psi, TimeSpan.FromSeconds(60))
            .GetAwaiter().GetResult();
        if (result.TimedOut) return ("error", "timeout");
        if (result.OutputTruncated) return ("error", "output limit exceeded");
        string stdout = result.StandardOutput;
        string stderr = result.StandardError;

        // Protocol: first line is "KIND:source" / "KIND:disasm" / "KIND:error", rest is payload.
        int nl = stdout.IndexOf('\n');
        if (nl < 0) return ("error", stderr.Trim().Length > 0 ? stderr : stdout);
        string first = stdout[..nl].Trim();
        string body = stdout[(nl + 1)..];
        if (first.StartsWith("KIND:"))
        {
            string kind = first[5..];
            return kind == "error" ? ("error", body.Trim().Length > 0 ? body : stderr) : (kind, body);
        }
        return ("error", stderr.Trim().Length > 0 ? stderr : stdout);
    }

    /// <summary>
    /// Embedded Python helper. Strips the .pyc header, unmarshals the code object, then:
    ///   1. tries a real decompiler (decompyle3 / uncompyle6) -> emits source, or
    ///   2. falls back to dis.dis (recurses into nested functions) -> emits bytecode.
    /// Prints "KIND:source|disasm|error" as the first line, payload after.
    /// </summary>
    private const string HelperScript = """
        import sys, io, marshal, dis

        # Belt-and-suspenders: make stdout UTF-8 and never let an unencodable
        # character abort the write (non-Latin identifiers/strings are common).
        for name in ("stdout", "stderr"):
            stream = getattr(sys, name)
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                setattr(sys, name, io.TextIOWrapper(stream.detach(), encoding="utf-8", errors="backslashreplace"))

        def main():
            pyc, header = sys.argv[1], int(sys.argv[2])
            with open(pyc, "rb") as f:
                data = f.read()
            code = marshal.loads(data[header:])

            # Layer 1: a real decompiler, if one is installed AND supports this version.
            try:
                import decompyle3
                out = io.StringIO()
                decompyle3.main.decompile(sys.version_info[:2], code, out)  # may raise on unsupported ver
                text = out.getvalue()
                if text.strip():
                    sys.stdout.write("KIND:source\n")
                    sys.stdout.write(text)
                    return
            except Exception:
                pass

            # Layer 2: version-matched bytecode disassembly (always works for our own Python).
            try:
                out = io.StringIO()
                dis.dis(code, file=out)
                sys.stdout.write("KIND:disasm\n")
                sys.stdout.write(out.getvalue())
                return
            except Exception as e:
                sys.stdout.write("KIND:error\n")
                sys.stdout.write(str(e))

        main()
        """;

    /// <summary>What we can read straight from the marshalled code object without Python.</summary>
    private static string RawSummary(PyEntry entry, byte[] pyc)
    {
        var sb = new StringBuilder();
        sb.Append("# Extracted Python code object: ").Append(entry.Name).Append("\r\n");
        sb.Append("# (No compatible Python found to disassemble; raw strings shown below.)\r\n");
        sb.Append("# Saved as a .pyc you can run through a decompiler (decompyle3/pycdc).\r\n\r\n");

        // Pull printable ASCII/UTF-8 runs from the marshalled body — reveals identifiers,
        // string literals, imported names, docstrings.
        foreach (var s in ExtractStrings(pyc, minLen: 4).Distinct().Take(400))
            sb.Append("    ").Append(s).Append("\r\n");
        return sb.ToString();
    }

    private static IEnumerable<string> ExtractStrings(byte[] data, int minLen)
    {
        var cur = new StringBuilder();
        foreach (byte b in data)
        {
            if (b >= 0x20 && b < 0x7F) cur.Append((char)b);
            else
            {
                if (cur.Length >= minLen) yield return cur.ToString();
                cur.Clear();
            }
        }
        if (cur.Length >= minLen) yield return cur.ToString();
    }
}
