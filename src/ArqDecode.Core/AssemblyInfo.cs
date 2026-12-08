namespace ArqDecode.Core;

/// <summary>A reference from an assembly to another assembly.</summary>
public sealed record AssemblyRef(string Name, Version Version);

/// <summary>Metadata read from a PE file (managed or native).</summary>
public sealed record AssemblyInfo(
    string Path,
    long Size,
    string Machine,
    bool IsManaged,
    string? AssemblyName,
    Version? Version,
    string? Culture,
    string? TargetFramework,
    int TypeCount,
    int MethodCount,
    bool HasEntryPoint,
    IReadOnlyList<AssemblyRef> References);
