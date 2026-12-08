using System.Diagnostics;
using System.Text;

namespace ArqDecode.Core;

internal sealed record ExternalProcessResult(
    int? ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut,
    bool OutputTruncated);

internal static class ExternalProcessRunner
{
    private const int StandardOutputLimit = 16_000_000;
    private const int StandardErrorLimit = 1_000_000;
    private static readonly TimeSpan CleanupTimeout = TimeSpan.FromSeconds(2);

    internal static async Task<ExternalProcessResult> RunAsync(
        ProcessStartInfo startInfo,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(startInfo);
        cancellationToken.ThrowIfCancellationRequested();
        startInfo.UseShellExecute = false;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.StandardOutputEncoding = Encoding.UTF8;
        startInfo.StandardErrorEncoding = Encoding.UTF8;

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        var process = new Process { StartInfo = startInfo };
        StreamReader? stdoutReader = null;
        StreamReader? stderrReader = null;
        var stdout = new OutputCapture(StandardOutputLimit);
        var stderr = new OutputCapture(StandardErrorLimit);
        Task completion = Task.CompletedTask;
        bool started = false;
        bool cleanupStarted = false;
        try
        {
            if (!process.Start()) throw new InvalidOperationException("Could not start external process.");
            started = true;
            stdoutReader = process.StandardOutput;
            stderrReader = process.StandardError;
            Task outputTask = stdout.DrainAsync(stdoutReader, deadline.Token);
            Task errorTask = stderr.DrainAsync(stderrReader, deadline.Token);
            Task exitTask = WaitForExitAsync(process, deadline.Token);
            completion = Task.WhenAll(exitTask, outputTask, errorTask);
            ObserveFaults(completion);

            // Descendants can keep the pipes open after the original process exits.
            await completion.WaitAsync(deadline.Token).ConfigureAwait(false);
            return new ExternalProcessResult(process.ExitCode, stdout.Text, stderr.Text,
                false, stdout.Truncated || stderr.Truncated);
        }
        catch (OperationCanceledException) when (started && deadline.IsCancellationRequested)
        {
            cleanupStarted = true;
            int? exitCode = TryGetExitCode(process);
            await CleanupAsync(process, stdoutReader, stderrReader, completion).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return new ExternalProcessResult(exitCode, "", "",
                true, stdout.Truncated || stderr.Truncated);
        }
        catch
        {
            if (started)
            {
                cleanupStarted = true;
                deadline.Cancel();
                await CleanupAsync(process, stdoutReader, stderrReader, completion).ConfigureAwait(false);
            }
            throw;
        }
        finally
        {
            if (!cleanupStarted)
            {
                IgnoreFailure(() => stdoutReader?.Dispose());
                IgnoreFailure(() => stderrReader?.Dispose());
                IgnoreFailure(process.Dispose);
            }
        }
    }

    private static async Task WaitForExitAsync(Process process, CancellationToken cancellationToken)
    {
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task CleanupAsync(
        Process process, StreamReader? stdout, StreamReader? stderr, Task completion)
    {
        using var deadline = new CancellationTokenSource(CleanupTimeout);
        Task kill = Task.Run(() => IgnoreFailure(() => process.Kill(entireProcessTree: true)));
        Task closeOutput = Task.Run(() => IgnoreFailure(() => stdout?.Dispose()));
        Task closeError = Task.Run(() => IgnoreFailure(() => stderr?.Dispose()));
        Task exit = WaitForExitAsync(process, deadline.Token);
        Task stopped = Task.WhenAll(kill, closeOutput, closeError, exit);
        Task dispose = stopped.ContinueWith(_ => IgnoreFailure(process.Dispose),
            CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        Task cleanup = Task.WhenAll(stopped, dispose, completion);
        ObserveFaults(cleanup);
        try
        {
            await cleanup.WaitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private static void IgnoreFailure(Action cleanup)
    {
        try { cleanup(); }
        catch { }
    }

    private static int? TryGetExitCode(Process process)
    {
        try { return process.HasExited ? process.ExitCode : null; }
        catch { return null; }
    }

    private static void ObserveFaults(Task task)
    {
        _ = task.ContinueWith(static completed => { _ = completed.Exception; },
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private sealed class OutputCapture(int limit)
    {
        private readonly StringBuilder _text = new();
        private int _truncated;

        internal string Text => _text.ToString();
        internal bool Truncated => Volatile.Read(ref _truncated) != 0;

        internal async Task DrainAsync(StreamReader reader, CancellationToken cancellationToken)
        {
            var buffer = new char[8192];
            while (true)
            {
                int read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0) return;
                int keep = Math.Min(read, limit - _text.Length);
                if (keep > 0) _text.Append(buffer, 0, keep);
                if (keep < read) Volatile.Write(ref _truncated, 1);
            }
        }
    }
}
