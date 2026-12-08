using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class CliAnalysisTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("CLI analysis: managed report is one JSON document", ManagedReport);
        suite.Add("CLI analysis: native report and hashes", NativeReport);
        suite.Add("CLI analysis: managed hash prints both fingerprints", ManagedHashes);
        suite.Add("CLI analysis: UTF-8 output file and overwrite rejection", OutputFile);
        suite.Add("CLI analysis: source cannot be overwritten", ProtectSource);
        suite.Add("CLI analysis: invalid inputs produce no report", InvalidArguments);
    }

    private static async Task<ExternalProcessResult> RunAsync(params string[] arguments)
    {
        string? cli = Environment.GetEnvironmentVariable("ARQDECODE_TEST_CLI");
        if (string.IsNullOrWhiteSpace(cli))
            throw new SkipTestException("Pass --cli <absolute-path-to-arqdecode.dll> to include CLI checks.");
        Check(Path.IsPathFullyQualified(cli) && File.Exists(cli), "ARQDECODE_TEST_CLI is not an existing absolute CLI path.");
        var start = new ProcessStartInfo("dotnet")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
        };
        start.ArgumentList.Add(cli);
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        var result = await ExternalProcessRunner.RunAsync(start, TimeSpan.FromSeconds(15));
        Check(!result.TimedOut && !result.OutputTruncated, "CLI analysis hung or exceeded its output limit.");
        return result;
    }

    private static async Task ManagedReport()
    {
        using var work = new TestWorkspace();
        string path = work.PathFor("сборка с пробелами.dll");
        File.Copy(typeof(CliAnalysisTests).Assembly.Location, path);
        var result = await RunAsync("report", path);
        Check(result.ExitCode == 0 && result.StandardError.Length == 0, "Managed report failed: " + result.StandardError);
        using var json = JsonDocument.Parse(result.StandardOutput);
        var root = json.RootElement;
        Check(root.GetProperty("schemaVersion").GetInt32() == 1 &&
            root.GetProperty("fileName").GetString() == Path.GetFileName(path) &&
            root.GetProperty("pe").GetProperty("isManaged").GetBoolean() &&
            root.GetProperty("managed").GetProperty("assemblyName").GetString() == "ArqDecode.RegressionTests" &&
            root.GetProperty("native").ValueKind == JsonValueKind.Null, "Unexpected managed JSON shape.");
        Check(root.GetProperty("hashes").GetProperty("sha256").GetString() == ExpectedSha256(path),
            "CLI report contains an incorrect digest.");
        Check(!root.TryGetProperty("path", out _), "CLI report includes an absolute path.");
    }

    private static async Task NativeReport()
    {
        using var work = new TestWorkspace();
        string path = AnalysisTests.CreateNativeFixture(work.PathFor("native data.exe"));
        var result = await RunAsync("report", path);
        Check(result.ExitCode == 0 && result.StandardError.Length == 0, "Native report failed: " + result.StandardError);
        using var json = JsonDocument.Parse(result.StandardOutput);
        var root = json.RootElement;
        Check(root.GetProperty("pe").GetProperty("entryPointRva").GetUInt32() == 0x1000 &&
            root.GetProperty("pe").GetProperty("hasEntryPoint").GetBoolean() &&
            root.GetProperty("native").GetProperty("sections")[0].GetProperty("entropy").GetDouble() == 8.0 &&
            root.GetProperty("managed").ValueKind == JsonValueKind.Null, "Unexpected native JSON metadata.");
        var hashes = await RunAsync("hash", path);
        Check(hashes.ExitCode == 0 && hashes.StandardOutput.Contains("SHA-256:  " + ExpectedSha256(path), StringComparison.Ordinal) &&
            hashes.StandardOutput.Contains("Sections entropy:", StringComparison.Ordinal), "Native hash output regressed.");
    }

    private static async Task ManagedHashes()
    {
        string path = typeof(CliAnalysisTests).Assembly.Location;
        var result = await RunAsync("hash", path);
        string md5 = Convert.ToHexString(MD5.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
        Check(result.ExitCode == 0 && result.StandardOutput.Contains("MD5:      " + md5, StringComparison.Ordinal) &&
            result.StandardOutput.Contains("SHA-256:  " + ExpectedSha256(path), StringComparison.Ordinal),
            "Managed hash command omitted or miscomputed the fingerprints.");
    }

    private static async Task OutputFile()
    {
        using var work = new TestWorkspace();
        string input = AnalysisTests.CreateNativeFixture(work.PathFor("отчёт.exe"));
        string output = work.PathFor("результат анализа.json");
        var result = await RunAsync("report", input, "--output", output);
        Check(result.ExitCode == 0 && result.StandardOutput.Length == 0, "File output leaked a JSON/banner into stdout.");
        byte[] bytes = File.ReadAllBytes(output);
        Check(!bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }), "Output has a UTF-8 BOM.");
        using var json = JsonDocument.Parse(bytes);
        Check(json.RootElement.GetProperty("fileName").GetString() == "отчёт.exe", "UTF-8 file name was not preserved.");
        var collision = await RunAsync("report", input, "-o", output);
        Check(collision.ExitCode == 1 && collision.StandardOutput.Length == 0 && collision.StandardError.Length > 0 &&
            bytes.AsSpan().SequenceEqual(File.ReadAllBytes(output)), "An existing report was overwritten.");
    }

    private static async Task ProtectSource()
    {
        using var work = new TestWorkspace();
        string input = AnalysisTests.CreateNativeFixture(work.PathFor("source.exe"));
        byte[] original = File.ReadAllBytes(input);
        var result = await RunAsync("report", input, "-o", input);
        Check(result.ExitCode == 1 && result.StandardOutput.Length == 0 && result.StandardError.Length > 0 &&
            original.AsSpan().SequenceEqual(File.ReadAllBytes(input)), "Report output corrupted its source.");
    }

    private static async Task InvalidArguments()
    {
        using var work = new TestWorkspace();
        string input = AnalysisTests.CreateNativeFixture(work.PathFor("input.exe"));
        string invalid = work.PathFor("malformed.exe");
        File.WriteAllText(invalid, "untrusted data, never run");
        string output = work.PathFor("must-not-exist.json");
        string[][] cases =
        [
            ["report"],
            ["report", work.PathFor("missing.exe"), "-o", output],
            ["report", invalid, "-o", output],
            ["report", input, "--unknown", "-o", output],
            ["report", input, "-o"],
            ["report", input, "-o", ""],
            ["report", input, "-o", "--output"],
            ["report", input, input, "-o", output],
            ["report", input, "-o", output, "--output", output],
        ];
        foreach (string[] arguments in cases)
        {
            var result = await RunAsync(arguments);
            Check(result.ExitCode == 1 && result.StandardOutput.Length == 0 && result.StandardError.Length > 0,
                "Invalid invocation produced a report or incorrect exit status: " + string.Join(' ', arguments));
            Check(!File.Exists(output), "An invalid invocation created its output file.");
        }
    }

    private static string ExpectedSha256(string path) =>
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
}
