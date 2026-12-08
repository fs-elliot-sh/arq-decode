using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Text;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class RecoveryTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("Recovery: Core source path and temporary cleanup", SourceRecovery);
        suite.Add("Recovery: preserve useful nonzero pycdc output", NonzeroSource);
        suite.Add("Recovery: raw fallback remains available", RawRecovery);
        suite.Add("Recovery: shared PYZ decompiler rejects timed-out partial output", TimedOutSource);
        suite.Add("Recovery: helper reconfigures both streams as UTF-8", () => PythonEncoding(legacy: false));
        suite.Add("Recovery: helper supports streams without reconfigure", () => PythonEncoding(legacy: true));
    }

    private static void SourceRecovery()
    {
        using var fake = new FakePycdc();
        using var work = new TestWorkspace();
        var archive = ArchiveTests.CreateArchive(work.PathFor("input.pkg"),
            new ArchiveTests.ArchiveItem("entry", "FAKE_SOURCE"u8.ToArray(), 's'));
        var result = PythonCodeRecovery.Recover(archive, archive.Entries[0], null);
        Check(result.Kind == "source" && result.Text.Contains("value = 1"), "Core source fallback changed.");
        string input = InputPath(result.Text);
        Check(!File.Exists(input) && !Directory.Exists(Path.GetDirectoryName(input)), "Recovery left its temporary data directory behind.");
        string text = PythonCodeRecovery.DecompilePyc(PyInstallerArchive.WrapInPycHeader("FAKE_SOURCE"u8.ToArray(), 312));
        Check(text.Contains("value = 1") && !File.Exists(InputPath(text)), "Shared GUI entry point lost source output or temporary cleanup.");
    }

    private static void NonzeroSource()
    {
        using var fake = new FakePycdc();
        using var work = new TestWorkspace();
        var archive = ArchiveTests.CreateArchive(work.PathFor("input.pkg"),
            new ArchiveTests.ArchiveItem("entry", "FAKE_NONZERO"u8.ToArray(), 's'));
        var result = PythonCodeRecovery.Recover(archive, archive.Entries[0], null);
        Check(result.Kind == "source" && result.Text.Contains("value = 1"), "Useful nonzero-exit output was rejected despite previous recovery semantics.");
    }

    private static void RawRecovery()
    {
        using var fake = new FakePycdc();
        using var work = new TestWorkspace();
        var archive = ArchiveTests.CreateArchive(work.PathFor("input.pkg"),
            new ArchiveTests.ArchiveItem("entry", "FAKE_EMPTY visible_marker"u8.ToArray(), 's'));
        var result = PythonCodeRecovery.Recover(archive, archive.Entries[0], null);
        Check(result.Kind == "raw" && result.Text.Contains("visible_marker"), "Raw fallback was lost.");
    }

    private static void TimedOutSource()
    {
        using var fake = new FakePycdc();
        var timer = Stopwatch.StartNew();
        string result = PythonCodeRecovery.DecompilePyc(
            PyInstallerArchive.WrapInPycHeader("FAKE_HANG"u8.ToArray(), 312), TimeSpan.FromSeconds(1));
        Check(result.Length == 0, "Timed-out partial source was treated as successful output.");
        Check(timer.Elapsed < TimeSpan.FromSeconds(5), "The shared decompiler ignored its requested deadline.");
    }

    private static async Task PythonEncoding(bool legacy)
    {
        string helper = (string)typeof(PythonCodeRecovery)
            .GetField("HelperScript", BindingFlags.NonPublic | BindingFlags.Static)!.GetRawConstantValue()!;
        int main = helper.IndexOf("def main():", StringComparison.Ordinal);
        Check(main > 0, "Cannot locate the helper's stream setup.");
        string bootstrap = """
            import sys, io
            class LegacyStream:
                def __init__(self, stream):
                    self.stream = stream
                def __getattr__(self, name):
                    if name == "reconfigure":
                        raise AttributeError(name)
                    return getattr(self.stream, name)
            for name in ("stdout", "stderr"):
                stream = io.TextIOWrapper(getattr(sys, name).detach(), encoding="ascii")
                setattr(sys, name, LegacyStream(stream) if LEGACY else stream)
            """.Replace("LEGACY", legacy ? "True" : "False", StringComparison.Ordinal);
        string script = bootstrap + "\n" + helper[..main] + "\nsys.stdout.write('кириллица 日本語\\n')\nsys.stderr.write('диагностика 日本語\\n')\n";
        var info = new ProcessStartInfo(PythonCodeRecovery.FindPython() ?? "python")
        {
            UseShellExecute = false, CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        info.ArgumentList.Add("-I");
        info.ArgumentList.Add("-X");
        info.ArgumentList.Add("utf8");
        info.ArgumentList.Add("-c");
        info.ArgumentList.Add(script);
        ExternalProcessResult result;
        try { result = await ExternalProcessRunner.RunAsync(info, TimeSpan.FromSeconds(10)); }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 2)
        { throw new SkipTestException("Python is unavailable for helper encoding checks."); }
        Check(result.ExitCode == 0 && !result.TimedOut, "Helper encoding setup failed: " + result.StandardError);
        Check(result.StandardOutput.TrimEnd('\r', '\n') == "кириллица 日本語", "Helper stdout did not use UTF-8.");
        Check(result.StandardError.TrimEnd('\r', '\n') == "диагностика 日本語", "Helper stderr did not use UTF-8.");
    }

    private static string InputPath(string text)
    {
        string? line = text.Split('\n').FirstOrDefault(line => line.StartsWith("# INPUT: ", StringComparison.Ordinal));
        Check(line is not null, "Fake decompiler was not selected.");
        return line![9..].TrimEnd('\r');
    }

    internal static IDisposable? InstallFakePycdc() =>
        string.Equals(Path.GetFileNameWithoutExtension(Environment.ProcessPath), "dotnet", StringComparison.OrdinalIgnoreCase)
            ? null : new FakePycdc(parentOwned: true);

    private sealed class FakePycdc : IDisposable
    {
        private readonly string _path = Path.Combine(AppContext.BaseDirectory, "pycdc.exe");
        private readonly bool _ownsFile;

        internal FakePycdc(bool parentOwned = false)
        {
            string executable = Environment.ProcessPath!;
            if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                throw new SkipTestException("These recovery integration checks need the generated apphost executable.");
            if (!parentOwned && Environment.GetEnvironmentVariable("ARQDECODE_TEST_SHARED_PYCDC") == "1")
            {
                Check(File.ReadAllBytes(_path).AsSpan().SequenceEqual(File.ReadAllBytes(executable)),
                    "The parent-owned decompiler is not the trusted test apphost.");
                return;
            }
            if (File.Exists(_path)) throw new InvalidOperationException("An existing pycdc next to the tests will not be overwritten.");
            File.Copy(executable, _path);
            if (!string.Equals(PythonCodeRecovery.FindPycdc(), _path, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(_path);
                throw new InvalidOperationException("Cannot isolate the trusted fake decompiler.");
            }
            _ownsFile = true;
        }

        public void Dispose()
        {
            if (_ownsFile) File.Delete(_path);
        }
    }
}
