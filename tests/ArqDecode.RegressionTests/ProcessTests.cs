using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class ProcessTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("Process: concurrently drain large stdout and stderr", DrainBoth);
        suite.Add("Process: Unicode and literal argument boundaries", UnicodeArguments);
        suite.Add("Process: preserve nonzero exit and diagnostics", NonzeroExit);
        suite.Add("Process: timeout stops a hung process", HungProcess);
        suite.Add("Process: timeout stops a live descendant tree", DescendantTree);
        suite.Add("Process: inherited pipes cannot extend the deadline", InheritedPipe);
        suite.Add("Process: cancellation has bounded cleanup", Cancellation);
        suite.Add("Process: stdout capture is bounded", OutputCap);
        suite.Add("Process: stderr capture is bounded and still drained", ErrorCap);
        suite.Add("Process: startup failure does not hang", StartupFailure);
    }

    private static ProcessStartInfo StartInfo(params string[] args)
    {
        var info = Program.ChildStartInfo(args);
        info.RedirectStandardOutput = true;
        info.RedirectStandardError = true;
        info.StandardOutputEncoding = Encoding.UTF8;
        info.StandardErrorEncoding = Encoding.UTF8;
        return info;
    }

    private static async Task DrainBoth()
    {
        var result = await ExternalProcessRunner.RunAsync(StartInfo("both"), TimeSpan.FromSeconds(10));
        Check(!result.TimedOut && !result.OutputTruncated && result.ExitCode == 0, "Large dual-stream child failed or timed out.");
        Check(result.StandardOutput.Length == 2_000_000 && result.StandardOutput.All(c => c == 'O'), "Stdout was lost or corrupted.");
        Check(result.StandardError.Length == 800_000 && result.StandardError.All(c => c == 'E'), "Stderr was lost or corrupted.");
    }

    private static async Task UnicodeArguments()
    {
        string[] arguments = ["space in argument", "quotes \" stay literal", @"C:\folder with spaces\module.pyc", "кириллица 日本語"];
        var result = await ExternalProcessRunner.RunAsync(StartInfo(["args", .. arguments]), TimeSpan.FromSeconds(10));
        Check(!result.TimedOut && result.ExitCode == 0, "Argument child failed.");
        Check(result.StandardOutput == string.Join('\u001f', arguments), "ArgumentList boundaries or UTF-8 changed.");
        Check(result.StandardError == "диагностика 日本語", "UTF-8 stderr changed.");
    }

    private static async Task NonzeroExit()
    {
        var result = await ExternalProcessRunner.RunAsync(StartInfo("failure"), TimeSpan.FromSeconds(10));
        Check(!result.TimedOut && result.ExitCode == 7, "Nonzero exit code was hidden.");
        Check(result.StandardOutput == "partial output" && result.StandardError == "expected failure", "Failure output was lost.");
    }

    private static async Task HungProcess()
    {
        using var work = new TestWorkspace();
        string pid = work.PathFor("child.pid");
        try
        {
            var timer = Stopwatch.StartNew();
            var result = await ExternalProcessRunner.RunAsync(StartInfo("hang", pid), TimeSpan.FromSeconds(2));
            Check(result.TimedOut, "Hung child did not time out.");
            Check(timer.Elapsed < TimeSpan.FromSeconds(6), "Timeout cleanup exceeded its bound.");
            await AssertExited(pid);
        }
        finally { KillOwnedProcess(pid); }
    }

    private static async Task DescendantTree()
    {
        using var work = new TestWorkspace();
        string parent = work.PathFor("parent.pid");
        string child = work.PathFor("child.pid");
        try
        {
            var timer = Stopwatch.StartNew();
            var result = await ExternalProcessRunner.RunAsync(StartInfo("tree", work.Root), TimeSpan.FromSeconds(2));
            Check(result.TimedOut && timer.Elapsed < TimeSpan.FromSeconds(6), "Descendant-tree timeout was not bounded.");
            await AssertExited(parent);
            await AssertExited(child);
        }
        finally
        {
            KillOwnedProcess(parent);
            KillOwnedProcess(child);
        }
    }

    private static async Task InheritedPipe()
    {
        using var work = new TestWorkspace();
        string child = work.PathFor("child.pid");
        string parent = work.PathFor("parent.pid");
        try
        {
            var timer = Stopwatch.StartNew();
            Task<ExternalProcessResult> execution = ExternalProcessRunner.RunAsync(
                StartInfo("pipe-parent", child, parent), TimeSpan.FromSeconds(6));
            while (!File.Exists(parent + ".ready") && timer.Elapsed < TimeSpan.FromSeconds(3))
                await Task.Delay(10);
            Check(File.Exists(parent + ".ready"), "Inherited-pipe fixture did not become ready.");
            using Process? parentProcess = OpenOwnedProcess(parent);
            Check(parentProcess is not null, "Fixture parent exited before the handshake.");
            File.WriteAllText(parent + ".release", "release");
            await parentProcess!.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
            Check(parentProcess.ExitCode == 0 && !execution.IsCompleted, "The fixture did not leave a pipe open after normal parent exit.");
            var result = await execution;
            Check(result.TimedOut, "Exit of the parent bypassed the pipe deadline.");
            Check(timer.Elapsed >= TimeSpan.FromSeconds(5) && timer.Elapsed < TimeSpan.FromSeconds(10),
                "Inherited pipe did not obey the configured deadline and cleanup bound.");
        }
        finally
        {
            KillOwnedProcess(parent);
            KillOwnedProcess(child);
        }
    }

    private static async Task Cancellation()
    {
        using var work = new TestWorkspace();
        string pid = work.PathFor("child.pid");
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var timer = Stopwatch.StartNew();
        bool cancelled = false;
        try
        {
            try
            {
                await ExternalProcessRunner.RunAsync(StartInfo("hang", pid), TimeSpan.FromSeconds(20), cancellation.Token);
            }
            catch (OperationCanceledException) { cancelled = true; }
            Check(cancelled && timer.Elapsed < TimeSpan.FromSeconds(6), "Cancellation did not return promptly.");
            await AssertExited(pid);
        }
        finally { KillOwnedProcess(pid); }
    }

    private static async Task OutputCap()
    {
        var result = await ExternalProcessRunner.RunAsync(StartInfo("cap-out"), TimeSpan.FromSeconds(15));
        Check(!result.TimedOut && result.ExitCode == 0 && result.OutputTruncated, "Excess stdout was not drained and flagged.");
        Check(result.StandardOutput.Length <= 16_000_000, "Stdout capture exceeded its limit.");
    }

    private static async Task ErrorCap()
    {
        var result = await ExternalProcessRunner.RunAsync(StartInfo("cap-err"), TimeSpan.FromSeconds(10));
        Check(!result.TimedOut && result.ExitCode == 0 && result.OutputTruncated, "Excess stderr blocked completion or was not flagged.");
        Check(result.StandardError.Length <= 1_000_000 && result.StandardOutput == "completed", "Stderr capture exceeded its limit or prevented stdout capture.");
    }

    private static async Task StartupFailure()
    {
        using var work = new TestWorkspace();
        var info = new ProcessStartInfo(work.PathFor("missing-program.exe"))
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
        };
        try
        {
            var result = await ExternalProcessRunner.RunAsync(info, TimeSpan.FromSeconds(2));
            Check(result.ExitCode is null && !result.TimedOut, "Startup failure looked like a completed process.");
        }
        catch (Win32Exception) { }
    }

    private static async Task AssertExited(string pidFile)
    {
        Check(File.Exists(pidFile), "Timed fixture did not reach its ready marker.");
        using Process? process = OpenOwnedProcess(pidFile);
        if (process is null) return;
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));
        Check(process.HasExited, $"Fixture process {process.Id} survived timeout cleanup.");
    }

    private static Process? OpenOwnedProcess(string identityFile)
    {
        if (!File.Exists(identityFile)) return null;
        string[] identity = File.ReadAllLines(identityFile);
        if (identity.Length != 2 || !int.TryParse(identity[0], out int pid) || !long.TryParse(identity[1], out long started))
            throw new InvalidDataException("Invalid fixture identity marker.");
        Process? process = null;
        try
        {
            process = Process.GetProcessById(pid);
            _ = process.SafeHandle;
            if (process.StartTime.ToUniversalTime().Ticks == started) return process;
            process.Dispose();
            return null;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            process?.Dispose();
            return null;
        }
    }

    private static void KillOwnedProcess(string pidFile)
    {
        try
        {
            using Process? process = OpenOwnedProcess(pidFile);
            if (process is null) return;
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            process.WaitForExit(2_000);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception) { }
    }
}
