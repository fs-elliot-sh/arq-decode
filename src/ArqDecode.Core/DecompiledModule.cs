using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Disassembler;
using ICSharpCode.Decompiler.Metadata;
using ICSharpCode.Decompiler.TypeSystem;

namespace ArqDecode.Core;

/// <summary>One type entry for a UI tree: a display name plus what's needed to decompile it.</summary>
public sealed record TypeItem(string Namespace, string Name, FullTypeName FullName)
{
    /// <summary>Simple name shown as a tree leaf.</summary>
    public override string ToString() => Name;
}

/// <summary>
/// A loaded assembly kept in memory so a UI can browse types and decompile them
/// one at a time without re-reading the file. Reuses a single decompiler instance.
/// </summary>
public sealed class DecompiledModule
{
    private readonly CSharpDecompiler _decompiler;

    private DecompiledModule(string path, CSharpDecompiler decompiler, IReadOnlyList<TypeItem> types)
    {
        Path = path;
        _decompiler = decompiler;
        Types = types;
    }

    public string Path { get; }
    public IReadOnlyList<TypeItem> Types { get; }

    /// <summary>Load a managed assembly. Throws <see cref="Decompiler.DecodeException"/> if native.</summary>
    public static DecompiledModule Load(string path)
    {
        Decompiler.RequireManaged(path);
        var decompiler = new CSharpDecompiler(path, Decompiler.CreateSettings());

        var types = new List<TypeItem>();
        foreach (var td in decompiler.TypeSystem.MainModule.TypeDefinitions)
        {
            if (td.DeclaringTypeDefinition is not null) continue;   // top-level only
            if (td.Name is "<Module>") continue;
            if (td.Name.Contains('<') || td.Name.Contains('>')) continue; // compiler-generated
            types.Add(new TypeItem(td.Namespace, td.Name, td.FullTypeName));
        }

        types.Sort((a, b) =>
        {
            int ns = string.CompareOrdinal(a.Namespace, b.Namespace);
            return ns != 0 ? ns : string.CompareOrdinal(a.Name, b.Name);
        });

        return new DecompiledModule(path, decompiler, types);
    }

    /// <summary>Distinct namespaces present, in sorted order (empty string = global namespace).</summary>
    public IReadOnlyList<string> Namespaces =>
        Types.Select(t => t.Namespace).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToArray();

    /// <summary>Decompile a single type to C#.</summary>
    public string DecompileType(TypeItem item) => _decompiler.DecompileTypeAsString(item.FullName);

    /// <summary>Decompile the whole module to C#.</summary>
    public string DecompileWhole() => _decompiler.DecompileWholeModuleAsString();

    /// <summary>Disassemble a single type to CIL / IL bytecode.</summary>
    public string DecompileTypeToIL(TypeItem item)
    {
        using var module = new PEFile(Path);
        using var sw = new StringWriter();
        var output = new PlainTextOutput(sw);
        var dis = new ReflectionDisassembler(output, default);
        var metadata = module.Metadata;
        foreach (var handle in metadata.TypeDefinitions)
        {
            var td = metadata.GetTypeDefinition(handle);
            string ns = metadata.GetString(td.Namespace);
            string name = metadata.GetString(td.Name);
            if (ns == item.Namespace && name == item.Name)
            {
                dis.DisassembleType(module, handle);
                return sw.ToString();
            }
        }
        return $"; IL disassembly for type '{item.Name}' not found.";
    }

    /// <summary>Disassemble the entire assembly to CIL / IL bytecode.</summary>
    public string DecompileWholeToIL() => Decompiler.DecompileWholeToIL(Path);
}
