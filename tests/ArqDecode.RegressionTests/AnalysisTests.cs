using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class AnalysisTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("Analysis: empty and abc fingerprint vectors", KnownHashes);
        suite.Add("Analysis: fingerprints span multiple buffers", MultiBufferHashes);
        suite.Add("Analysis: unreadable files do not produce empty fingerprints", HashFailures);
        suite.Add("Analysis: managed report metadata and fingerprints", ManagedReport);
        suite.Add("Analysis: synthetic native PE report", NativeReport);
        suite.Add("Analysis: report excludes local paths and is deterministic", PrivateReport);
        suite.Add("Analysis: malformed input is rejected", InvalidReport);
    }

    private static void KnownHashes()
    {
        using var work = new TestWorkspace();
        string path = work.PathFor("hash-input");
        File.WriteAllBytes(path, []);
        Check(FileHashes.Compute(path) == new FileHashes(
            "d41d8cd98f00b204e9800998ecf8427e", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            "Empty-file fingerprints do not match the published vectors.");
        File.WriteAllBytes(path, "abc"u8.ToArray());
        Check(FileHashes.Compute(path) == new FileHashes(
            "900150983cd24fb0d6963f7d28e17f72", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "abc fingerprints do not match the published vectors.");
    }

    private static void MultiBufferHashes()
    {
        using var work = new TestWorkspace();
        string path = work.PathFor("million-a");
        File.WriteAllBytes(path, Enumerable.Repeat((byte)'a', 1_000_000).ToArray());
        Check(FileHashes.Compute(path) == new FileHashes(
            "7707d6ae4e027c70eea2a935c2296f21", "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
            "Multi-buffer fingerprints are incorrect.");
    }

    private static void HashFailures()
    {
        using var work = new TestWorkspace();
        bool missing = false;
        try { FileHashes.Compute(work.PathFor("missing")); }
        catch (FileNotFoundException) { missing = true; }
        Check(missing, "A missing file returned fingerprints.");
        string path = work.PathFor("locked");
        File.WriteAllText(path, "locked");
        using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        bool rejected = false;
        try { FileHashes.Compute(path); }
        catch (IOException) { rejected = true; }
        Check(rejected, "An unreadable file returned empty or invented fingerprints.");
    }

    private static void ManagedReport()
    {
        string path = typeof(AnalysisTests).Assembly.Location;
        var report = StaticAnalysisReport.Create(path);
        var name = typeof(AnalysisTests).Assembly.GetName();
        Check(report.SchemaVersion == 1 && report.FileName == Path.GetFileName(path), "Wrong report identity.");
        Check(report.Pe.IsManaged && report.Pe.HasEntryPoint && report.Pe.EntryPointRva is null,
            "Managed entry point was lost or confused with a native RVA.");
        Check(report.Language.Language == ".NET" && report.Language.Evidence.Count > 0, "Managed evidence missing.");
        Check(report.Native is null && report.Managed is { TypeCount: > 0, MethodCount: > 0 }, "Wrong managed branch.");
        Check(report.Managed!.AssemblyName == name.Name && report.Managed.Version == name.Version!.ToString(),
            "Assembly identity differs from the fixture metadata.");
        Check(report.Managed.References.Any(r => r.Name == "ArqDecode.Core") &&
            report.Managed.TargetFramework?.Contains(".NETCoreApp", StringComparison.Ordinal) == true,
            "Managed references or target framework missing.");
        CheckFingerprints(report, path);
    }

    private static void NativeReport()
    {
        using var work = new TestWorkspace();
        string path = CreateNativeFixture(work.PathFor("native.exe"));
        var report = StaticAnalysisReport.Create(path);
        Check(!report.Pe.IsManaged && report.Pe.Machine == "Amd64" && report.Pe.HasEntryPoint &&
            report.Pe.EntryPointRva == 0x1000, "Native PE architecture or entry point incorrect.");
        Check(report.Managed is null && report.Native is { Is64Bit: true, ImportDllCount: 0,
            ImportFunctionCount: 0, NamedExportCount: 0, Imphash: null }, "Wrong native metadata.");
        var section = report.Native!.Sections.Single();
        Check(section.Name == ".text" && section.RawPointer == 0x200 && section.RawSize == 0x200 &&
            section.VirtualAddress == 0x1000 && section.Flags == "R-X" && section.Entropy == 8.0,
            "Section locations, permissions or entropy changed.");
        Check(report.Language.Language == "C/C++" && report.Language.Evidence.Count > 0, "Native language evidence missing.");
        CheckFingerprints(report, path);
        var native = NativeModule.Load(path);
        Check(native.Md5 == report.Hashes.Md5 && native.Sha256 == report.Hashes.Sha256,
            "NativeModule fingerprints differ from the report.");
        var detected = LanguageDetector.Detect(path);
        Check(detected.Language == report.Language.Language && detected.Detail == report.Language.Detail &&
            detected.Evidence.SequenceEqual(report.Language.Evidence), "Detector overloads disagree.");
    }

    private static void PrivateReport()
    {
        using var work = new TestWorkspace();
        Directory.CreateDirectory(work.PathFor("first"));
        Directory.CreateDirectory(work.PathFor("другая папка"));
        string first = CreateNativeFixture(work.PathFor("first", "пример.exe"));
        string second = work.PathFor("другая папка", "пример.exe");
        File.Copy(first, second);
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        string json = JsonSerializer.Serialize(StaticAnalysisReport.Create(first), options);
        Check(json == JsonSerializer.Serialize(StaticAnalysisReport.Create(second), options), "Report depends on its directory or clock.");
        using var document = JsonDocument.Parse(json);
        Check(document.RootElement.GetProperty("fileName").GetString() == "пример.exe", "Unicode file name changed.");
        Check(!json.Contains(work.Root, StringComparison.OrdinalIgnoreCase) &&
            !document.RootElement.TryGetProperty("path", out _) &&
            !document.RootElement.TryGetProperty("generatedAt", out _), "Report exposes its local directory or timestamp.");
    }

    private static void InvalidReport()
    {
        using var work = new TestWorkspace();
        string path = work.PathFor("not-a-pe.exe");
        File.WriteAllText(path, "This fixture is data, never an executable.");
        bool rejected = false;
        try { StaticAnalysisReport.Create(path); }
        catch (BadImageFormatException) { rejected = true; }
        Check(rejected, "Malformed PE data produced a successful report.");
    }

    private static void CheckFingerprints(StaticAnalysisReport report, string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        Check(report.SizeBytes == bytes.LongLength &&
            report.Hashes.Md5 == Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant() &&
            report.Hashes.Sha256 == Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(),
            "Report size or fingerprints do not describe the complete file.");
    }

    internal static string CreateNativeFixture(string path)
    {
        byte[] image = new byte[0x400];
        void U16(int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset), value);
        void U32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(offset), value);
        U16(0, 0x5a4d);
        U32(0x3c, 0x80);
        U32(0x80, 0x4550);
        U16(0x84, 0x8664);
        U16(0x86, 1);
        U16(0x94, 0xf0);
        U16(0x96, 0x22);
        const int optional = 0x98;
        U16(optional, 0x20b);
        U32(optional + 4, 0x200);
        U32(optional + 16, 0x1000);
        U32(optional + 20, 0x1000);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(optional + 24), 0x140000000);
        U32(optional + 32, 0x1000);
        U32(optional + 36, 0x200);
        U16(optional + 40, 6);
        U16(optional + 48, 6);
        U32(optional + 56, 0x2000);
        U32(optional + 60, 0x200);
        U16(optional + 68, 3);
        U32(optional + 108, 16);
        const int section = optional + 0xf0;
        ".text"u8.CopyTo(image.AsSpan(section));
        U32(section + 8, 0x200);
        U32(section + 12, 0x1000);
        U32(section + 16, 0x200);
        U32(section + 20, 0x200);
        U32(section + 36, 0x60000020);
        for (int index = 0x200; index < image.Length; index++) image[index] = (byte)index;
        File.WriteAllBytes(path, image);
        return path;
    }
}
