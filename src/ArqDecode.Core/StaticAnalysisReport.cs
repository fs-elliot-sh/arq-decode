namespace ArqDecode.Core;

/// <summary>A local, versioned PE report without absolute paths or generation timestamps.</summary>
public sealed record StaticAnalysisReport(
    int SchemaVersion,
    string FileName,
    long SizeBytes,
    FileHashes Hashes,
    PeAnalysis Pe,
    LanguageResult Language,
    ManagedAnalysis? Managed,
    NativeAnalysis? Native)
{
    /// <summary>Reads metadata and fingerprints only; never executes the input or recovery tools.</summary>
    public static StaticAnalysisReport Create(string path)
    {
        // Keep the source open for reading throughout collection. On Windows this
        // also prevents replacement or writing between metadata and fingerprint reads.
        using var input = File.OpenRead(path);
        var info = Decompiler.GetInfo(path);
        if (info.IsManaged)
        {
            var managed = new ManagedAnalysis(info.AssemblyName, info.Version?.ToString(),
                info.Culture, info.TargetFramework, info.TypeCount, info.MethodCount,
                info.References.Select(r => new AssemblyReferenceAnalysis(r.Name, r.Version.ToString())).ToArray());
            return new StaticAnalysisReport(1, Path.GetFileName(path), input.Length, FileHashes.Compute(path),
                new PeAnalysis(info.Machine, true, info.HasEntryPoint, null),
                new LanguageResult(".NET", $"managed assembly, {info.TargetFramework}", true,
                    ["CLR header present (managed PE)"]), managed, null);
        }

        var native = NativeModule.Load(path);
        return new StaticAnalysisReport(1, Path.GetFileName(path), input.Length,
            new FileHashes(native.Md5, native.Sha256),
            new PeAnalysis(native.Machine, false, native.EntryPointRva != 0, native.EntryPointRva),
            LanguageDetector.Detect(native), null,
            new NativeAnalysis(native.Is64Bit,
                string.IsNullOrEmpty(native.Imphash) ? null : native.Imphash,
                native.Imports.Count, native.Imports.Sum(dll => dll.Functions.Count), native.Exports.Count,
                native.Sections.Select(s => new SectionAnalysis(s.Name, s.VirtualAddress, s.VirtualSize,
                    s.RawPointer, s.RawSize, s.Flags, s.Entropy)).ToArray()));
    }
}

public sealed record PeAnalysis(string Machine, bool IsManaged, bool HasEntryPoint, uint? EntryPointRva);

public sealed record ManagedAnalysis(
    string? AssemblyName, string? Version, string? Culture, string? TargetFramework,
    int TypeCount, int MethodCount, IReadOnlyList<AssemblyReferenceAnalysis> References);

public sealed record AssemblyReferenceAnalysis(string Name, string Version);

public sealed record NativeAnalysis(
    bool Is64Bit, string? Imphash, int ImportDllCount, int ImportFunctionCount,
    int NamedExportCount, IReadOnlyList<SectionAnalysis> Sections);

public sealed record SectionAnalysis(
    string Name, uint VirtualAddress, uint VirtualSize, uint RawPointer,
    uint RawSize, string Flags, double Entropy);
