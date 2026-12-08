using System.Diagnostics;
using System.Reflection;
using System.Text;

namespace ArqDecode.RegressionTests;

internal static class Program
{
    internal static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        if (args is ["--child", ..])
            return await RunChildAsync(args[1..]);
        if (args is [var pyc] && pyc.EndsWith(".pyc", StringComparison.OrdinalIgnoreCase))
            return await RunFakeDecompilerAsync(pyc);
        if (args is ["--cli", var cli])
        {
            if (!Path.IsPathFullyQualified(cli) || !File.Exists(cli))
            {
                Console.Error.WriteLine("--cli requires an existing absolute path to the built arqdecode.dll.");
                return 1;
            }
            Environment.SetEnvironmentVariable("ARQDECODE_TEST_CLI", cli);
            args = [];
        }

        var tests = new TestSuite();
        ArchiveTests.Register(tests);
        ProcessTests.Register(tests);
        RecoveryTests.Register(tests);
        AnalysisTests.Register(tests);
        CliAnalysisTests.Register(tests);
        TypeDecompilationTests.Register(tests);
        CliTypeTests.Register(tests);
        return args is ["--single", var name]
            ? await tests.RunSingleAsync(name)
            : await tests.RunAsync();
    }

    internal static ProcessStartInfo ChildStartInfo(params string[] args) =>
        SelfStartInfo(["--child", .. args]);

    internal static ProcessStartInfo SelfStartInfo(params string[] args)
    {
        string executable = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot locate the test executable.");
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            info.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        foreach (string argument in args) info.ArgumentList.Add(argument);
        return info;
    }

    private static async Task<int> RunChildAsync(string[] args)
    {
        switch (args[0])
        {
            case "both":
                await Task.WhenAll(
                    WriteBytesAsync(Console.OpenStandardOutput(), (byte)'O', 2_000_000),
                    WriteBytesAsync(Console.OpenStandardError(), (byte)'E', 800_000));
                return 0;
            case "args":
                Console.Write(string.Join('\u001f', args[1..]));
                Console.Error.Write("диагностика 日本語");
                return 0;
            case "failure":
                Console.Write("partial output");
                Console.Error.Write("expected failure");
                return 7;
            case "cap-out":
                await WriteBytesAsync(Console.OpenStandardOutput(), (byte)'X', 16_100_000);
                return 0;
            case "cap-err":
                await WriteBytesAsync(Console.OpenStandardError(), (byte)'X', 1_100_000);
                Console.Write("completed");
                return 0;
            case "hang":
                WriteIdentity(args[1]);
                await Task.Delay(Timeout.InfiniteTimeSpan);
                return 0;
            case "tree":
                WriteIdentity(Path.Combine(args[1], "parent.pid"));
                using (Process child = Process.Start(ChildStartInfo("hang", Path.Combine(args[1], "child.pid")))!)
                    await Task.Delay(Timeout.InfiniteTimeSpan);
                return 0;
            case "pipe-parent":
                WriteIdentity(args[2]);
                using (Process child = Process.Start(ChildStartInfo("finite-hold", args[1]))!)
                {
                    await WaitForFileAsync(args[1]);
                    File.WriteAllText(args[2] + ".ready", "ready");
                    await WaitForFileAsync(args[2] + ".release");
                }
                return 0;
            case "finite-hold":
                WriteIdentity(args[1]);
                await Task.Delay(TimeSpan.FromSeconds(10));
                return 0;
            default:
                throw new ArgumentException($"Unknown child mode: {args[0]}");
        }
    }

    private static async Task<int> RunFakeDecompilerAsync(string path)
    {
        string marker = Encoding.ASCII.GetString(File.ReadAllBytes(path));
        if (marker.Contains("FAKE_EMPTY", StringComparison.Ordinal))
        {
            Console.WriteLine("# No source available.");
            return 1;
        }
        Console.WriteLine("# INPUT: " + path);
        Console.WriteLine("value = 1");
        Console.WriteLine("other = 2");
        Console.WriteLine("result = value + other");
        if (marker.Contains("FAKE_HANG", StringComparison.Ordinal))
        {
            await Console.Out.FlushAsync();
            await Task.Delay(Timeout.InfiniteTimeSpan);
        }
        return marker.Contains("FAKE_NONZERO", StringComparison.Ordinal) ? 9 : 0;
    }

    private static void WriteIdentity(string path)
    {
        using var process = Process.GetCurrentProcess();
        File.WriteAllText(path, $"{process.Id}\n{process.StartTime.ToUniversalTime().Ticks}");
    }

    private static async Task WaitForFileAsync(string path)
    {
        var watch = Stopwatch.StartNew();
        while (!File.Exists(path) && watch.Elapsed < TimeSpan.FromSeconds(3))
            await Task.Delay(10);
        if (!File.Exists(path)) throw new TimeoutException("Child did not start.");
    }

    private static async Task WriteBytesAsync(Stream stream, byte value, int count)
    {
        byte[] chunk = new byte[16_384];
        Array.Fill(chunk, value);
        while (count > 0)
        {
            int length = Math.Min(count, chunk.Length);
            await stream.WriteAsync(chunk.AsMemory(0, length));
            count -= length;
        }
        await stream.FlushAsync();
    }
}

internal sealed class TestSuite
{
    private readonly List<(string Name, Func<Task> Body)> _tests = [];

    internal void Add(string name, Action body) => Add(name, () => { body(); return Task.CompletedTask; });
    internal void Add(string name, Func<Task> body) => _tests.Add((name, body));

    internal async Task<int> RunSingleAsync(string name)
    {
        try
        {
            await _tests.Single(test => test.Name == name).Body();
            return 0;
        }
        catch (SkipTestException ex)
        {
            Console.WriteLine(ex.Message);
            return 77;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    internal async Task<int> RunAsync()
    {
        int passed = 0, failed = 0, skipped = 0;
        foreach (var (name, _) in _tests)
        {
            using var fakeDecompiler = name.StartsWith("Recovery:", StringComparison.Ordinal)
                ? RecoveryTests.InstallFakePycdc() : null;
            var info = Program.SelfStartInfo("--single", name);
            info.Environment["ARQDECODE_TEST_SHARED_PYCDC"] = fakeDecompiler is null ? "0" : "1";
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;
            info.StandardOutputEncoding = Encoding.UTF8;
            info.StandardErrorEncoding = Encoding.UTF8;
            using var process = Process.Start(info)!;
            Task<string> stdout = process.StandardOutput.ReadToEndAsync();
            Task<string> stderr = process.StandardError.ReadToEndAsync();
            Task completion = Task.WhenAll(process.WaitForExitAsync(), stdout, stderr);
            try
            {
                await completion.WaitAsync(TimeSpan.FromSeconds(30));
                switch (process.ExitCode)
                {
                    case 0:
                        Console.WriteLine($"PASS {name}");
                        passed++;
                        break;
                    case 77:
                        Console.WriteLine($"SKIP {name}: {stdout.Result.Trim()}");
                        skipped++;
                        break;
                    default:
                        Console.Error.WriteLine($"FAIL {name}: {stderr.Result.Trim()} {stdout.Result.Trim()}");
                        failed++;
                        break;
                }
            }
            catch (TimeoutException)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)); }
                catch (TimeoutException) { }
                process.StandardOutput.Dispose();
                process.StandardError.Dispose();
                _ = completion.ContinueWith(task => { _ = task.Exception; },
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
                Console.Error.WriteLine($"FAIL {name}: independent test-process watchdog expired.");
                return 1;
            }
        }
        Console.WriteLine($"Results: {passed} passed, {failed} failed, {skipped} skipped.");
        return failed == 0 ? 0 : 1;
    }

    internal static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}

internal sealed class SkipTestException(string message) : Exception(message);

internal sealed class TestWorkspace : IDisposable
{
    internal string Root { get; } = Path.Combine(Path.GetTempPath(), "arqdecode-regression-" + Guid.NewGuid().ToString("N"));

    internal TestWorkspace() => Directory.CreateDirectory(Root);

    internal string PathFor(params string[] parts) => Path.Combine([Root, .. parts]);

    public void Dispose()
    {
        if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true);
    }
}
