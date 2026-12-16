using System.Text;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.CliAnalysisTests;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class CliTypeTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("CLI types: list names round-trip through selected C#", ListRoundTrip);
        suite.Add("CLI types: selected generic nested IL", SelectedIL);
        suite.Add("CLI types: Unicode input and new UTF-8 output", OutputFile);
        suite.Add("CLI types: source and existing output stay intact", ProtectFiles);
        suite.Add("CLI types: invalid selector and options create no output", InvalidArguments);
        suite.Add("CLI types: ambiguous and cyclic metadata are user errors", InvalidMetadata);
        suite.Add("CLI types: whole-module and project modes still work", ExistingModes);
    }

    private static async Task ListRoundTrip()
    {
        string input = TypeDecompilationTests.Input;
        var list = await RunAsync("list", input);
        Check(list.ExitCode == 0, "Listing failed: " + list.StandardError);
        string[] names = list.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var (type, marker) in TypeDecompilationTests.Leaves.Where((_, index) => index is 0 or 3 or 6 or 7))
        {
            string key = names.Single(name => name == type.FullName);
            var selected = await RunAsync("decompile", input, "--type", key);
            Check(selected.ExitCode == 0 && selected.StandardError.Length == 0, "Selected C# failed: " + selected.StandardError);
            TypeDecompilationTests.CheckOnlyMarker(selected.StandardOutput, marker);
        }
        var all = await RunAsync("list", input, "--all");
        Check(all.ExitCode == 0 && all.StandardOutput.Contains('<') &&
            !all.StandardOutput.Split(['\r', '\n']).Contains("<Module>", StringComparer.Ordinal), "list --all regressed.");
    }

    private static async Task SelectedIL()
    {
        var result = await RunAsync("decompile", TypeDecompilationTests.Input,
            "--type", typeof(TypeFixtures.Alpha.Container<>.Member<>).FullName!, "--il");
        Check(result.ExitCode == 0 && result.StandardError.Length == 0 &&
            result.StandardOutput.Contains("ldstr", StringComparison.Ordinal), "Selected IL failed: " + result.StandardError);
        TypeDecompilationTests.CheckOnlyMarker(result.StandardOutput, "TYPE_GENERIC_MEMBER_MARKER");
    }

    private static async Task OutputFile()
    {
        using var work = new TestWorkspace();
        string input = work.PathFor("тестовая сборка.dll");
        File.Copy(TypeDecompilationTests.Input, input);
        foreach (bool il in new[] { false, true })
        {
            string output = work.PathFor(il ? "тип результат.il" : "тип результат.cs");
            string[] arguments = ["decompile", input, "--type", typeof(TypeFixtures.Alpha.Пример).FullName!, "-o", output];
            var result = await RunAsync(il ? [.. arguments, "--il"] : arguments);
            Check(result.ExitCode == 0 && result.StandardOutput.Length == 0, "Selected file output failed: " + result.StandardError);
            byte[] bytes = File.ReadAllBytes(output);
            Check(!bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }), "Selected output has a UTF-8 BOM.");
            TypeDecompilationTests.CheckOnlyMarker(new UTF8Encoding(false, true).GetString(bytes), "TYPE_UNICODE_MARKER");
            CheckNoTemporaryFiles(work, output, "Successful selected output");
        }
    }

    private static async Task ProtectFiles()
    {
        using var work = new TestWorkspace();
        string input = work.PathFor("source.dll");
        File.Copy(TypeDecompilationTests.Input, input);
        byte[] original = File.ReadAllBytes(input);

        foreach (bool il in new[] { false, true })
        {
            string output = work.PathFor(il ? "existing.il" : "existing.cs");
            byte[] sentinel = Encoding.UTF8.GetBytes("sentinel");
            File.WriteAllBytes(output, sentinel);

            string[] outputCommand = ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "-o", output];
            var outputCollision = await RunAsync(il ? [.. outputCommand, "--il"] : outputCommand);
            CheckUserError(outputCollision);
            Check(original.AsSpan().SequenceEqual(File.ReadAllBytes(input)) &&
                sentinel.AsSpan().SequenceEqual(File.ReadAllBytes(output)),
                "Selected output overwrote an existing file or changed its source.");
            CheckNoTemporaryFiles(work, output, "Existing selected destination");

            string[] sourceCommand = ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "-o", input];
            var sourceCollision = await RunAsync(il ? [.. sourceCommand, "--il"] : sourceCommand);
            CheckUserError(sourceCollision);
            Check(original.AsSpan().SequenceEqual(File.ReadAllBytes(input)) &&
                sentinel.AsSpan().SequenceEqual(File.ReadAllBytes(output)),
                "Selected output overwrote its input or changed an existing output.");
            CheckNoTemporaryFiles(work, input, "Selected output matching its source");

            var unknown = await RunAsync(il
                ? ["decompile", input, "--type", "Missing.Type", "-o", output, "--il"]
                : ["decompile", input, "--type", "Missing.Type", "-o", output]);
            CheckUserError(unknown);
            Check(sentinel.AsSpan().SequenceEqual(File.ReadAllBytes(output)),
                "Failed selection damaged an existing output.");
            CheckNoTemporaryFiles(work, output, "Failed selected decompilation");
        }
    }

    private static async Task InvalidArguments()
    {
        using var work = new TestWorkspace();
        string input = TypeDecompilationTests.Input;
        string output = work.PathFor("must-not-exist.cs");
        string directory = work.PathFor("must-not-exist-project");
        string[][] cases =
        [
            ["decompile", input, "--type"],
            ["decompile", input, "--type", "", "-o", output],
            ["decompile", input, "--type", " ", "-o", output],
            ["decompile", input, "--type", "--il", "-o", output],
            ["decompile", input, "--type", "Widget", "-o", output],
            ["decompile", input, "--type", "typefixtures.Alpha.Widget", "-o", output],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Outer.Widget", "-o", output],
            ["decompile", input, "--type", "System.String", "--il", "-o", output],
            ["decompile", input, "--type", "Missing.Type", "-o", output],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "--type", "TypeFixtures.Beta.Widget", "-o", output],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "--project", "-o", directory],
            ["decompile", input, "--project", "--type", "TypeFixtures.Alpha.Widget", "-o", directory],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "-o", output, "--output", output],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "-o", ""],
            ["decompile", input, "--type", "TypeFixtures.Alpha.Widget", "-o", "--il"],
            ["decompile", input, input, "--type", "TypeFixtures.Alpha.Widget", "-o", output],
            ["list", input, input],
        ];
        foreach (string[] arguments in cases)
        {
            CheckUserError(await RunAsync(arguments));
            Check(!File.Exists(output) && !Directory.Exists(directory), "Invalid selection created an output or project directory.");
        }
    }

    private static async Task InvalidMetadata()
    {
        using var work = new TestWorkspace();
        foreach (string kind in new[] { "duplicate", "cycle" })
        {
            string input = TypeDecompilationTests.CreateMetadataFixture(work.PathFor(kind + ".dll"), kind);
            string output = work.PathFor(kind + ".cs");
            var result = await RunAsync("decompile", input, "--type", "Fixture.Duplicate", "-o", output);
            CheckUserError(result);
            Check(result.StandardError.Contains(kind == "duplicate" ? "ambiguous" : "cyclic", StringComparison.OrdinalIgnoreCase) &&
                !File.Exists(output), "Malformed metadata did not produce the expected safe error.");
        }
        string invalid = work.PathFor("invalid.dll");
        File.WriteAllText(invalid, "metadata data only");
        CheckUserError(await RunAsync("decompile", invalid, "--type", "Some.Type"));
        string native = AnalysisTests.CreateNativeFixture(work.PathFor("native.exe"));
        CheckUserError(await RunAsync("decompile", native, "--type", "Some.Type"));
    }

    private static async Task ExistingModes()
    {
        using var work = new TestWorkspace();
        // A small, trusted metadata-only assembly is sufficient to exercise these
        // routes without decompiling the entire regression harness and its dependencies.
        string input = TypeDecompilationTests.CreateMetadataFixture(work.PathFor("whole.dll"), "escaped");
        var whole = await RunAsync("decompile", input);
        Check(whole.ExitCode == 0 && whole.StandardOutput.Contains("class", StringComparison.Ordinal), "Whole C# mode regressed.");
        var il = await RunAsync("decompile", input, "--il");
        Check(il.ExitCode == 0 && il.StandardOutput.Contains(".class", StringComparison.Ordinal), "Whole IL mode regressed.");
        string project = work.PathFor("project");
        var result = await RunAsync("decompile", input, "--project", "-o", project);
        Check(result.ExitCode == 0 && Directory.EnumerateFiles(project, "*.csproj").Any() &&
            Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories).Any(), "Project export regressed: " + result.StandardError);
    }

    private static void CheckNoTemporaryFiles(TestWorkspace work, string output, string context)
    {
        string pattern = $".{Path.GetFileName(output)}.*.tmp";
        Check(!Directory.EnumerateFiles(work.Root, pattern, SearchOption.TopDirectoryOnly).Any(),
            $"{context} left a temporary output file.");
    }

    private static void CheckUserError(ExternalProcessResult result) => Check(
        result.ExitCode == 1 && result.StandardOutput.Length == 0 && result.StandardError.StartsWith("error:", StringComparison.Ordinal),
        "Expected exit 1 with stderr and no code; got " + result.ExitCode + ": " + result.StandardError);
}
