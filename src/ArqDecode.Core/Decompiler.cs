using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.CSharp.ProjectDecompiler;
using ICSharpCode.Decompiler.Metadata;

namespace ArqDecode.Core;

/// <summary>
/// The decompilation engine, shared by the CLI and the GUI.
/// Wraps the ILSpy engine (ICSharpCode.Decompiler).
/// </summary>
public static class Decompiler
{
    /// <summary>Thrown for expected, user-facing problems (bad input, native file, ...).</summary>
    public sealed class DecodeException(string message) : Exception(message);

    // C# 12 is the newest language version the shipping .NET 8 SDK's compiler accepts.
    // The decompiler defaults to a much newer "latest", which makes reconstructed
    // projects fail to rebuild; pinning to 12 keeps --project output round-trippable
    // while still covering every feature a .NET 8 assembly can contain.
    internal static DecompilerSettings CreateSettings() =>
        new(LanguageVersion.CSharp12_0)
        {
            ThrowOnAssemblyResolveErrors = false,
        };

    /// <summary>True if the file is a managed (.NET) PE image.</summary>
    public static bool IsManaged(string path)
    {
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        return pe.HasMetadata && pe.PEHeaders.CorHeader is not null;
    }

    /// <summary>Read PE/assembly metadata. Works for native files too (IsManaged=false).</summary>
    public static AssemblyInfo GetInfo(string path)
    {
        RequireFile(path);
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);

        string machine = pe.PEHeaders.CoffHeader.Machine.ToString();
        bool managed = pe.HasMetadata && pe.PEHeaders.CorHeader is not null;
        long size = new FileInfo(path).Length;

        if (!managed)
            return new AssemblyInfo(Path.GetFullPath(path), size, machine, false,
                null, null, null, null, 0, 0, false, []);

        var mr = pe.GetMetadataReader();
        string? name = null; Version? ver = null; string? culture = null;
        if (mr.IsAssembly)
        {
            var asm = mr.GetAssemblyDefinition();
            name = mr.GetString(asm.Name);
            ver = asm.Version;
            culture = mr.GetString(asm.Culture);
            if (string.IsNullOrEmpty(culture)) culture = "neutral";
        }

        var refs = new List<AssemblyRef>();
        foreach (var handle in mr.AssemblyReferences)
        {
            var r = mr.GetAssemblyReference(handle);
            refs.Add(new AssemblyRef(mr.GetString(r.Name), r.Version));
        }

        bool hasEntry = pe.PEHeaders.CorHeader!.EntryPointTokenOrRelativeVirtualAddress != 0;

        return new AssemblyInfo(
            Path.GetFullPath(path), size, machine, true,
            name, ver, culture, DetectTfm(mr),
            mr.TypeDefinitions.Count, mr.MethodDefinitions.Count,
            hasEntry, refs);
    }

    /// <summary>List type names. Compiler-generated types (closures, iterators) are optional.</summary>
    public static IReadOnlyList<string> ListTypeNames(string path, bool includeCompilerGenerated = false)
    {
        RequireManaged(path);
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        var mr = pe.GetMetadataReader();

        var result = new List<string>();
        foreach (var handle in mr.TypeDefinitions)
        {
            var t = mr.GetTypeDefinition(handle);
            string ns = mr.GetString(t.Namespace);
            string name = mr.GetString(t.Name);
            if (name == "<Module>") continue;
            if (!includeCompilerGenerated && (name.Contains('<') || name.Contains('>'))) continue;
            result.Add(string.IsNullOrEmpty(ns) ? name : $"{ns}.{name}");
        }
        return result;
    }

    /// <summary>Decompile the whole module to a single C# string.</summary>
    public static string DecompileWhole(string path)
    {
        RequireManaged(path);
        var decompiler = new CSharpDecompiler(path, CreateSettings());
        return decompiler.DecompileWholeModuleAsString();
    }

    /// <summary>Disassemble the whole managed module to CIL/IL assembly instructions.</summary>
    public static string DecompileWholeToIL(string path)
    {
        RequireManaged(path);
        using var module = new PEFile(path);
        using var sw = new StringWriter();
        var output = new PlainTextOutput(sw);
        var dis = new ICSharpCode.Decompiler.Disassembler.ReflectionDisassembler(output, default);
        dis.WriteAssemblyHeader(module);
        dis.WriteModuleHeader(module);
        dis.WriteModuleContents(module);
        return sw.ToString();
    }

    /// <summary>Reconstruct a full Visual Studio project (.csproj + sources) in targetDir.</summary>
    public static void DecompileToProject(string path, string targetDir)
    {
        RequireManaged(path);
        Directory.CreateDirectory(targetDir);

        using var module = new PEFile(path);
        var resolver = new UniversalAssemblyResolver(
            path, throwOnError: false, module.DetectTargetFrameworkId());

        var decompiler = new WholeProjectDecompiler(
            CreateSettings(), resolver, projectWriter: null,
            assemblyReferenceClassifier: null, debugInfoProvider: null);
        decompiler.DecompileProject(module, targetDir);
    }

    // ---- helpers -----------------------------------------------------------

    internal static void RequireFile(string path)
    {
        if (!File.Exists(path))
            throw new DecodeException($"file not found: {path}");
    }

    internal static void RequireManaged(string path)
    {
        RequireFile(path);
        if (!IsManaged(path))
            throw new DecodeException(
                $"'{Path.GetFileName(path)}' is a native binary, not a .NET assembly. " +
                "Arq Decode decompiles managed (.NET) code only.");
    }

    internal static string DetectTfm(MetadataReader mr)
    {
        foreach (var handle in mr.GetCustomAttributes(EntityHandle.AssemblyDefinition))
        {
            var attr = mr.GetCustomAttribute(handle);
            if (attr.Constructor.Kind != HandleKind.MemberReference) continue;
            var ctor = mr.GetMemberReference((MemberReferenceHandle)attr.Constructor);
            if (ctor.Parent.Kind != HandleKind.TypeReference) continue;
            var type = mr.GetTypeReference((TypeReferenceHandle)ctor.Parent);
            if (mr.GetString(type.Name) != "TargetFrameworkAttribute") continue;

            var value = attr.DecodeValue(StringArgProvider.Instance);
            if (value.FixedArguments.Length > 0 && value.FixedArguments[0].Value is string s)
                return s;
        }
        return "";
    }

    /// <summary>Minimal custom-attribute value decoder: we only read string arguments.</summary>
    private sealed class StringArgProvider : ICustomAttributeTypeProvider<string>
    {
        public static readonly StringArgProvider Instance = new();
        public string GetPrimitiveType(PrimitiveTypeCode typeCode) => "";
        public string GetSystemType() => "";
        public string GetSZArrayType(string elementType) => "";
        public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) => "";
        public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) => "";
        public string GetTypeFromSerializedName(string name) => "";
        public PrimitiveTypeCode GetUnderlyingEnumType(string type) => PrimitiveTypeCode.Int32;
        public bool IsSystemType(string type) => false;
    }
}
