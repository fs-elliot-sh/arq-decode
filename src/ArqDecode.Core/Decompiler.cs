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

    /// <summary>List exact reflection definition names, including nested owners and generic arity.</summary>
    public static IReadOnlyList<string> ListTypeNames(string path, bool includeCompilerGenerated = false)
    {
        RequireManaged(path);
        using var fs = File.OpenRead(path);
        using var pe = new PEReader(fs);
        var mr = pe.GetMetadataReader();

        var names = BuildTypeNames(mr);
        var result = new List<string>();
        foreach (var handle in mr.TypeDefinitions)
        {
            var t = mr.GetTypeDefinition(handle);
            if (mr.GetString(t.Name) == "<Module>") continue;
            string name = names[handle];
            if (!includeCompilerGenerated && (name.Contains('<') || name.Contains('>'))) continue;
            result.Add(name);
        }
        return result;
    }

    /// <summary>Decompile one exact, case-sensitive reflection definition name from the input module.</summary>
    public static string DecompileType(string path, string typeName)
    {
        RequireManaged(path);
        using var module = new PEFile(path);
        var handle = ResolveType(module.Metadata, typeName);
        var resolver = new UniversalAssemblyResolver(
            path, throwOnError: false, module.DetectTargetFrameworkId());
        var decompiler = new CSharpDecompiler(module, resolver, CreateSettings());
        return decompiler.DecompileTypesAsString([handle]);
    }

    /// <summary>Disassemble one exact reflection definition name to CIL/IL.</summary>
    public static string DecompileTypeToIL(string path, string typeName)
    {
        RequireManaged(path);
        using var module = new PEFile(path);
        var handle = ResolveType(module.Metadata, typeName);
        using var sw = new StringWriter();
        var dis = new ICSharpCode.Decompiler.Disassembler.ReflectionDisassembler(new PlainTextOutput(sw), default);
        dis.DisassembleType(module, handle);
        return sw.ToString();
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

    private static TypeDefinitionHandle ResolveType(MetadataReader metadata, string typeName)
    {
        if (string.IsNullOrWhiteSpace(typeName))
            throw new DecodeException("a non-empty reflection type name is required.");

        var names = BuildTypeNames(metadata);
        TypeDefinitionHandle match = default;
        foreach (var handle in metadata.TypeDefinitions)
        {
            if (metadata.GetString(metadata.GetTypeDefinition(handle).Name) == "<Module>") continue;
            if (!string.Equals(names[handle], typeName, StringComparison.Ordinal)) continue;
            if (!match.IsNil)
                throw new DecodeException($"type name '{typeName}' is ambiguous in the input module.");
            match = handle;
        }
        if (match.IsNil)
            throw new DecodeException($"type '{typeName}' was not found in the input module. Use 'list' for exact names.");
        return match;
    }

    private static Dictionary<TypeDefinitionHandle, string> BuildTypeNames(MetadataReader metadata)
    {
        var names = new Dictionary<TypeDefinitionHandle, string>();
        foreach (var initial in metadata.TypeDefinitions)
        {
            var pending = new List<(TypeDefinitionHandle Handle, string Name)>();
            var visited = new HashSet<TypeDefinitionHandle>();
            var current = initial;
            string prefix;
            while (!names.TryGetValue(current, out prefix!))
            {
                // Metadata is untrusted. Walk iteratively and reject owner cycles before
                // handing any definition to the decompiler's type system.
                if (!visited.Add(current))
                    throw new DecodeException("invalid type metadata: cyclic declaring-type chain.");
                var definition = metadata.GetTypeDefinition(current);
                string name = EscapeReflectionName(metadata.GetString(definition.Name));
                var owner = definition.GetDeclaringType();
                if (owner.IsNil)
                {
                    string ns = EscapeReflectionName(metadata.GetString(definition.Namespace));
                    prefix = string.IsNullOrEmpty(ns) ? name : $"{ns}.{name}";
                    names.Add(current, prefix);
                    break;
                }
                pending.Add((current, name));
                current = owner;
            }
            for (int i = pending.Count - 1; i >= 0; i--)
            {
                prefix += "+" + pending[i].Name;
                names.Add(pending[i].Handle, prefix);
            }
        }
        return names;
    }

    private static string EscapeReflectionName(string name) => name
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("+", "\\+", StringComparison.Ordinal)
        .Replace(",", "\\,", StringComparison.Ordinal)
        .Replace("[", "\\[", StringComparison.Ordinal)
        .Replace("]", "\\]", StringComparison.Ordinal)
        .Replace("&", "\\&", StringComparison.Ordinal)
        .Replace("*", "\\*", StringComparison.Ordinal);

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
