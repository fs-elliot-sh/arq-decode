using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class TypeDecompilationTests
{
    internal static string Input => typeof(TypeDecompilationTests).Assembly.Location;

    internal static readonly (Type Type, string Marker)[] Leaves =
    [
        (typeof(GlobalTypeFixture), "TYPE_GLOBAL_MARKER"),
        (typeof(TypeFixtures.Alpha.Widget), "TYPE_ALPHA_MARKER"),
        (typeof(TypeFixtures.Beta.Widget), "TYPE_BETA_MARKER"),
        (typeof(TypeFixtures.Alpha.Outer.Widget), "TYPE_OUTER_WIDGET_MARKER"),
        (typeof(TypeFixtures.Alpha.Outer.Sibling), "TYPE_SIBLING_MARKER"),
        (typeof(TypeFixtures.Alpha.Other.Widget), "TYPE_OTHER_WIDGET_MARKER"),
        (typeof(TypeFixtures.Alpha.Outer.Middle.Leaf), "TYPE_DEEP_MARKER"),
        (typeof(TypeFixtures.Alpha.Container<>.Member<>), "TYPE_GENERIC_MEMBER_MARKER"),
        (typeof(TypeFixtures.Alpha.Container<>.Leaf), "TYPE_INHERITED_GENERIC_MARKER"),
        (typeof(TypeFixtures.Alpha.Пример), "TYPE_UNICODE_MARKER"),
    ];

    internal static void Register(TestSuite suite)
    {
        suite.Add("Types: list uses reflection names and preserves generated filtering", ListNames);
        suite.Add("Types: namespace and global selection in C# and IL", () => CheckSelection(Leaves[..3]));
        suite.Add("Types: nested owners and siblings stay separate", () => CheckSelection(Leaves[3..6]));
        suite.Add("Types: deep generic and Unicode selection", () => CheckSelection(Leaves[6..]));
        suite.Add("Types: generic owner includes its own descendants", GenericOwner);
        suite.Add("Types: selection is exact and confined to input module", ExactNames);
        suite.Add("Types: duplicate definition names are ambiguous", AmbiguousNames);
        suite.Add("Types: declaring type cycles are rejected", OwnerCycle);
        suite.Add("Types: reflection escaping distinguishes literal nesting symbols", EscapedNames);
    }

    private static void ListNames()
    {
        var visible = Decompiler.ListTypeNames(Input);
        var all = Decompiler.ListTypeNames(Input, includeCompilerGenerated: true);
        foreach (var (type, _) in Leaves)
            Check(visible.Contains(type.FullName!, StringComparer.Ordinal), "Missing reflection name: " + type.FullName);
        Check(visible.Contains(typeof(TypeFixtures.Alpha.Container<>).FullName!, StringComparer.Ordinal),
            "Generic definition arity was lost.");
        Check(!visible.Any(name => name.Contains('<') || name.Contains('>')) &&
            all.Any(name => name.Contains('<')) && all.Count > visible.Count &&
            !all.Contains("<Module>", StringComparer.Ordinal), "Compiler-generated filtering or module exclusion changed.");
        Check(!visible.Contains("Widget", StringComparer.Ordinal) &&
            !visible.Contains("TypeFixtures.Alpha.Outer.Widget", StringComparer.Ordinal), "List returned a short or dotted nested alias.");
    }

    private static void CheckSelection(IEnumerable<(Type Type, string Marker)> leaves)
    {
        foreach (var (type, marker) in leaves)
        {
            CheckOnlyMarker(Decompiler.DecompileType(Input, type.FullName!), marker);
            CheckOnlyMarker(Decompiler.DecompileTypeToIL(Input, type.FullName!), marker);
        }
    }

    internal static void CheckOnlyMarker(string code, string selected)
    {
        Check(code.Contains(selected, StringComparison.Ordinal), "Selected body is missing: " + selected);
        foreach (var (_, marker) in Leaves)
            if (marker != selected)
                Check(!code.Contains(marker, StringComparison.Ordinal), "Unrelated type body leaked: " + marker);
        Check(!code.Contains("TYPE_GENERIC_OUTER_MARKER", StringComparison.Ordinal), "Enclosing type body leaked into a leaf selection.");
    }

    private static void GenericOwner()
    {
        foreach (string code in new[]
        {
            Decompiler.DecompileType(Input, typeof(TypeFixtures.Alpha.Container<>).FullName!),
            Decompiler.DecompileTypeToIL(Input, typeof(TypeFixtures.Alpha.Container<>).FullName!),
        })
        {
            Check(code.Contains("TYPE_GENERIC_OUTER_MARKER", StringComparison.Ordinal) &&
                code.Contains("TYPE_GENERIC_MEMBER_MARKER", StringComparison.Ordinal) &&
                code.Contains("TYPE_INHERITED_GENERIC_MARKER", StringComparison.Ordinal), "Selected owner lost its own contents.");
            Check(!code.Contains("TYPE_BETA_MARKER", StringComparison.Ordinal), "Owner selection decompiled the whole module.");
        }
    }

    private static void ExactNames()
    {
        string[] invalid = ["", " ", "Widget", "typefixtures.Alpha.Widget", "TypeFixtures.Alpha.Outer.Widget",
            "TypeFixtures.Alpha.Container", "System.String", "<Module>", "Missing.Type"];
        foreach (string name in invalid)
        {
            ExpectDecodeError(() => Decompiler.DecompileType(Input, name));
            ExpectDecodeError(() => Decompiler.DecompileTypeToIL(Input, name));
        }
    }

    private static void AmbiguousNames()
    {
        using var work = new TestWorkspace();
        string input = CreateMetadataFixture(work.PathFor("ambiguous.dll"), "duplicate");
        ExpectDecodeError(() => Decompiler.DecompileType(input, "Fixture.Duplicate"), "ambiguous");
        ExpectDecodeError(() => Decompiler.DecompileTypeToIL(input, "Fixture.Duplicate"), "ambiguous");
    }

    private static void OwnerCycle()
    {
        using var work = new TestWorkspace();
        string input = CreateMetadataFixture(work.PathFor("cyclic.dll"), "cycle");
        ExpectDecodeError(() => Decompiler.ListTypeNames(input), "cyclic");
        ExpectDecodeError(() => Decompiler.DecompileType(input, "Fixture.First"), "cyclic");
        ExpectDecodeError(() => Decompiler.DecompileTypeToIL(input, "Fixture.First"), "cyclic");
    }

    private static void EscapedNames()
    {
        using var work = new TestWorkspace();
        string input = CreateMetadataFixture(work.PathFor("escaped.dll"), "escaped");
        var names = Decompiler.ListTypeNames(input);
        Check(names.Contains(@"Fixture.Literal\+Leaf", StringComparer.Ordinal) &&
            names.Contains("Fixture.Literal+Leaf", StringComparer.Ordinal) &&
            names.Contains(@"Fixture.Slash\\\+Leaf", StringComparer.Ordinal),
            "Literal plus/backslash names collided with nested reflection names.");
    }

    internal static void ExpectDecodeError(Action action, string? diagnostic = null)
    {
        try { action(); }
        catch (Decompiler.DecodeException ex)
        {
            Check(diagnostic is null || ex.Message.Contains(diagnostic, StringComparison.OrdinalIgnoreCase),
                "Expected diagnostic is missing: " + ex.Message);
            return;
        }
        throw new InvalidOperationException("Invalid type selection unexpectedly succeeded.");
    }

    internal static string CreateMetadataFixture(string path, string kind)
    {
        var metadata = new MetadataBuilder();
        metadata.AddModule(0, metadata.GetOrAddString("fixture.dll"), metadata.GetOrAddGuid(Guid.NewGuid()), default, default);
        metadata.AddAssembly(metadata.GetOrAddString("TypeMetadataFixture"), new Version(1, 0), default, default, 0, AssemblyHashAlgorithm.None);
        TypeDefinitionHandle Add(string name, string ns = "Fixture") => metadata.AddTypeDefinition(
            TypeAttributes.Public, metadata.GetOrAddString(ns), metadata.GetOrAddString(name), default,
            MetadataTokens.FieldDefinitionHandle(1), MetadataTokens.MethodDefinitionHandle(1));
        Add("<Module>", "");
        switch (kind)
        {
            case "duplicate":
                Add("Duplicate");
                Add("Duplicate");
                break;
            case "cycle":
                var first = Add("First");
                var second = Add("Second");
                metadata.AddNestedType(first, second);
                metadata.AddNestedType(second, first);
                break;
            case "escaped":
                Add("Literal+Leaf");
                var owner = Add("Literal");
                var leaf = Add("Leaf", "");
                metadata.AddNestedType(leaf, owner);
                Add(@"Slash\+Leaf");
                break;
            default: throw new ArgumentException("Unknown fixture kind.", nameof(kind));
        }
        var pe = new ManagedPEBuilder(
            new PEHeaderBuilder(imageCharacteristics: Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(metadata), new BlobBuilder(), flags: CorFlags.ILOnly);
        var bytes = new BlobBuilder();
        pe.Serialize(bytes);
        File.WriteAllBytes(path, bytes.ToArray());
        return path;
    }
}
