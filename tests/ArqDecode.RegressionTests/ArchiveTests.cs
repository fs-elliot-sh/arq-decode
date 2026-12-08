using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using ArqDecode.Core;
using static ArqDecode.RegressionTests.TestSuite;

namespace ArqDecode.RegressionTests;

internal static class ArchiveTests
{
    internal static void Register(TestSuite suite)
    {
        suite.Add("CArchive: nested files and both separators", SafeArchive);
        suite.Add("CArchive: traversal and unsafe names are skipped", UnsafeArchive);
        suite.Add("CArchive: relative output paths", RelativeRoot);
        suite.Add("PYZ: relative output paths", RelativePyzRoot);
        suite.Add("PYZ: absolute path is rejected safely", AbsolutePyzPath);
        suite.Add("PYZ: modules, packages and invalid names", PyzModules);
        suite.Add("CArchive: nested PYZ modules", NestedPyz);
        suite.Add("CArchive: existing directory link", DirectoryLink);
        suite.Add("CArchive: extraction root link", RootLink);
        suite.Add("CArchive: linked root ancestor", RootAncestorLink);
        suite.Add("CArchive: linked nested PYZ directory", NestedPyzLink);
        suite.Add("PYZ: existing directory link", PyzDirectoryLink);
        suite.Add("CArchive: existing file symlink", FileLink);
        suite.Add("CArchive: dangling file symlink", DanglingFileLink);
        suite.Add("CArchive: hard link does not modify external file", HardLink);
    }

    private static void SafeArchive()
    {
        using var work = new TestWorkspace();
        var archive = CreateArchive(work.PathFor("input.pkg"),
            new("nested/one.txt", "one"u8.ToArray()),
            new("back\\two.txt", "two"u8.ToArray()),
            new("script", "code"u8.ToArray(), 's'));
        var written = archive.ExtractAll(work.PathFor("extract"));
        Check(written.Count == 3, "Expected three extracted files.");
        Check(File.ReadAllText(work.PathFor("extract", "nested", "one.txt")) == "one", "Forward-slash path changed.");
        Check(File.ReadAllText(work.PathFor("extract", "back", "two.txt")) == "two", "Backslash path changed.");
        CheckPyc(work.PathFor("extract", "script.pyc"), "code"u8);
        Check(written.All(File.Exists), "The result contains an unwritten path.");
        Check(archive.ExtractAll(work.PathFor("extract")).Count == 3, "Normal overwrite stopped working.");
        Check(Directory.GetFiles(work.PathFor("extract"), "*", SearchOption.AllDirectories).Length == 3, "Atomic writes left temporary files.");
    }

    private static void UnsafeArchive()
    {
        using var work = new TestWorkspace();
        string outside = work.PathFor("outside");
        string sibling = work.PathFor("extract-neighbor");
        Directory.CreateDirectory(outside);
        Directory.CreateDirectory(sibling);
        string sentinel = Path.Combine(outside, "sentinel.txt");
        File.WriteAllText(sentinel, "unchanged");
        File.WriteAllText(Path.Combine(sibling, "sentinel.txt"), "unchanged");
        var names = new List<string>
        {
            "../outside/sentinel.txt", "..\\outside\\sentinel.txt",
            "nested/../../outside/sentinel.txt", "../extract-neighbor/sentinel.txt",
            sentinel, "./ambiguous.txt", "nested/../ambiguous.txt", "stream.txt:payload",
            "trailing.", "trailing ", "nested./file.txt", "invalid\0name", "NUL", "nul.txt"
        };
        if (OperatingSystem.IsWindows())
        {
            names.Add(@"\\?\" + sentinel);
            names.Add(Path.GetPathRoot(work.Root)![..2] + "outside\\sentinel.txt");
        }
        var items = names.Select(name => new ArchiveItem(name, "untrusted"u8.ToArray())).ToList();
        items.Add(new("good.txt", "good"u8.ToArray()));
        var archive = CreateArchive(work.PathFor("input.pkg"), [.. items]);
        string originalCwd = Directory.GetCurrentDirectory();
        try
        {
            Directory.SetCurrentDirectory(work.Root);
            var written = archive.ExtractAll(work.PathFor("extract"));
            Check(written.Count == 1 && Path.GetFileName(written[0]) == "good.txt", "An unsafe name was accepted or stopped later extraction.");
        }
        finally { Directory.SetCurrentDirectory(originalCwd); }
        Check(File.ReadAllText(sentinel) == "unchanged", "Extraction modified an external sentinel.");
        Check(File.ReadAllText(Path.Combine(sibling, "sentinel.txt")) == "unchanged", "A prefix-neighbor directory was treated as contained.");
        Check(File.ReadAllText(work.PathFor("extract", "good.txt")) == "good", "Safe entry after rejected names was lost.");
    }

    private static void RelativeRoot()
    {
        using var work = new TestWorkspace();
        var archive = CreateArchive(work.PathFor("input.pkg"), new ArchiveItem("safe/item.txt", "ok"u8.ToArray()));
        string original = Directory.GetCurrentDirectory();
        try
        {
            Directory.SetCurrentDirectory(work.Root);
            var written = archive.ExtractAll("relative");
            Check(written.Count == 1 && written[0] == Path.Combine("relative", "safe", "item.txt") &&
                  !Path.IsPathRooted(written[0]) && File.Exists(written[0]), "Relative return-path contract changed.");
            Check(File.ReadAllText(work.PathFor("relative", "safe", "item.txt")) == "ok", "Relative output escaped its directory.");
        }
        finally { Directory.SetCurrentDirectory(original); }
    }

    private static void RelativePyzRoot()
    {
        using var work = new TestWorkspace();
        string original = Directory.GetCurrentDirectory();
        try
        {
            Directory.SetCurrentDirectory(work.Root);
            var written = PyInstallerArchive.ExtractPyz(
                CreatePyz(new PyzItem("package.module", false, "ok"u8.ToArray())), "relative", 312);
            Check(written.Count == 1 && written[0] == Path.Combine("relative", "package", "module.pyc") &&
                  !Path.IsPathRooted(written[0]) && File.Exists(written[0]), "Relative PYZ return-path contract changed.");
        }
        finally { Directory.SetCurrentDirectory(original); }
    }

    private static void AbsolutePyzPath()
    {
        using var work = new TestWorkspace();
        string name = work.PathFor("outside");
        string converted = Path.GetFullPath(name.Replace('.', Path.DirectorySeparatorChar) + ".pyc");
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!converted.StartsWith(Path.GetFullPath(work.Root) + Path.DirectorySeparatorChar, comparison))
            throw new SkipTestException("A dotted temporary-directory ancestor makes the unprotected PYZ case unsafe to run.");
        var written = PyInstallerArchive.ExtractPyz(
            CreatePyz(new PyzItem(name, false, "bad"u8.ToArray())), work.PathFor("extract"), 312);
        Check(written.Count == 0 && !File.Exists(converted), "An absolute PYZ name was accepted.");
    }

    private static void PyzModules()
    {
        using var work = new TestWorkspace();
        byte[] pyz = CreatePyz(
            new("package", true, "pkg"u8.ToArray()),
            new("package.module", false, "module"u8.ToArray()),
            new("bad..module", false, "bad"u8.ToArray()),
            new("bad/child", false, "bad"u8.ToArray()),
            new("bad\\child", false, "bad"u8.ToArray()),
            new("stream:ads", false, "bad"u8.ToArray()),
            new("trailing.", false, "bad"u8.ToArray()),
            new("", false, "bad"u8.ToArray()),
            new("last", false, "last"u8.ToArray()));
        var written = PyInstallerArchive.ExtractPyz(pyz, work.PathFor("extract"), 312);
        Check(written.Count == 3, "Invalid PYZ module name was accepted or valid entries were lost.");
        CheckPyc(work.PathFor("extract", "package", "__init__.pyc"), "pkg"u8);
        CheckPyc(work.PathFor("extract", "package", "module.pyc"), "module"u8);
        CheckPyc(work.PathFor("extract", "last.pyc"), "last"u8);
        Check(written.All(File.Exists), "PYZ returned nonexistent files.");
    }

    private static void NestedPyz()
    {
        using var work = new TestWorkspace();
        var archive = CreateArchive(work.PathFor("input.pkg"),
            new("sub/PYZ-00.pyz", CreatePyz(new PyzItem("package.module", false, "module"u8.ToArray())), 'z'),
            new("after.txt", "after"u8.ToArray()));
        var written = archive.ExtractAll(work.PathFor("extract"));
        Check(written.Count == 3, "Embedded PYZ archive was not expanded.");
        CheckPyc(work.PathFor("extract", "PYZ-00_extracted", "package", "module.pyc"), "module"u8);
    }

    private static void DirectoryLink()
    {
        using var work = new TestWorkspace();
        string root = work.PathFor("extract");
        string outside = work.PathFor("outside");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "sentinel.txt"), "unchanged");
        string link = Path.Combine(root, "redirect");
        CreateDirectoryLink(link, outside);
        try
        {
            var archive = CreateArchive(work.PathFor("input.pkg"),
                new("redirect/sentinel.txt", "bad"u8.ToArray()), new("good.txt", "good"u8.ToArray()));
            var written = archive.ExtractAll(root);
            Check(written.Count == 1, "Directory link was followed.");
            Check(File.ReadAllText(Path.Combine(outside, "sentinel.txt")) == "unchanged", "Directory link modified external data.");
        }
        finally { Directory.Delete(link); }
    }

    private static void RootLink()
    {
        using var work = new TestWorkspace();
        string outside = work.PathFor("outside");
        Directory.CreateDirectory(outside);
        string link = work.PathFor("extract");
        CreateDirectoryLink(link, outside);
        try
        {
            var archive = CreateArchive(work.PathFor("input.pkg"), new ArchiveItem("bad.txt", "bad"u8.ToArray()));
            bool rejected = false;
            try { archive.ExtractAll(link); } catch { rejected = true; }
            Check(rejected, "Linked extraction root was accepted.");
            Check(Directory.GetFiles(outside).Length == 0, "Linked extraction root received files.");
        }
        finally { Directory.Delete(link); }
    }

    private static void RootAncestorLink()
    {
        using var work = new TestWorkspace();
        string outside = work.PathFor("outside");
        Directory.CreateDirectory(outside);
        string link = work.PathFor("redirect");
        CreateDirectoryLink(link, outside);
        try
        {
            var archive = CreateArchive(work.PathFor("input.pkg"), new ArchiveItem("bad.txt", "bad"u8.ToArray()));
            bool rejected = false;
            try { archive.ExtractAll(Path.Combine(link, "new-root")); } catch { rejected = true; }
            Check(rejected && !Directory.Exists(Path.Combine(outside, "new-root")), "A linked ancestor was followed before root validation.");
        }
        finally { Directory.Delete(link); }
    }

    private static void NestedPyzLink()
    {
        using var work = new TestWorkspace();
        string root = work.PathFor("extract");
        string outside = work.PathFor("outside");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(outside);
        string link = Path.Combine(root, "PYZ-00_extracted");
        CreateDirectoryLink(link, outside);
        try
        {
            var archive = CreateArchive(work.PathFor("input.pkg"),
                new("PYZ-00.pyz", CreatePyz(new PyzItem("bad", false, "bad"u8.ToArray())), 'z'),
                new("good.txt", "good"u8.ToArray()));
            archive.ExtractAll(root);
            Check(Directory.GetFiles(outside).Length == 0, "Nested PYZ followed a linked extraction directory.");
            Check(File.Exists(Path.Combine(root, "good.txt")), "Unsafe embedded PYZ prevented later safe entries.");
        }
        finally { Directory.Delete(link); }
    }

    private static void PyzDirectoryLink()
    {
        using var work = new TestWorkspace();
        string root = work.PathFor("extract");
        string outside = work.PathFor("outside");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(outside);
        string sentinel = Path.Combine(outside, "module.pyc");
        File.WriteAllText(sentinel, "unchanged");
        string link = Path.Combine(root, "package");
        CreateDirectoryLink(link, outside);
        try
        {
            var written = PyInstallerArchive.ExtractPyz(CreatePyz(
                new("package.module", false, "bad"u8.ToArray()), new("good", false, "ok"u8.ToArray())), root, 312);
            Check(written.Count == 1 && File.ReadAllText(sentinel) == "unchanged", "PYZ followed a directory link.");
        }
        finally { Directory.Delete(link); }
    }

    private static void FileLink() => CheckFileLink(dangling: false);
    private static void DanglingFileLink() => CheckFileLink(dangling: true);

    private static void CheckFileLink(bool dangling)
    {
        using var work = new TestWorkspace();
        string root = work.PathFor("extract");
        Directory.CreateDirectory(root);
        string target = work.PathFor("outside.txt");
        if (!dangling) File.WriteAllText(target, "unchanged");
        string link = Path.Combine(root, "leaf.txt");
        try { File.CreateSymbolicLink(link, target); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        { throw new SkipTestException($"File symlinks unavailable: {ex.Message}"); }
        try
        {
            var archive = CreateArchive(work.PathFor("input.pkg"), new("leaf.txt", "bad"u8.ToArray()), new("good.txt", "ok"u8.ToArray()));
            var written = archive.ExtractAll(root);
            Check(written.Count == 1, "A final file symlink was accepted.");
            Check(dangling ? !File.Exists(target) : File.ReadAllText(target) == "unchanged", "A file symlink changed its external target.");
        }
        finally { File.Delete(link); }
    }

    private static void HardLink()
    {
        if (!OperatingSystem.IsWindows()) throw new SkipTestException("Windows hard-link check.");
        using var work = new TestWorkspace();
        string root = work.PathFor("extract");
        Directory.CreateDirectory(root);
        string sentinel = work.PathFor("outside.txt");
        File.WriteAllText(sentinel, "unchanged");
        string link = Path.Combine(root, "leaf.txt");
        if (!CreateHardLinkW(link, sentinel, IntPtr.Zero))
            throw new SkipTestException($"Hard links unavailable, error {Marshal.GetLastWin32Error()}.");
        var archive = CreateArchive(work.PathFor("input.pkg"), new ArchiveItem("leaf.txt", "replacement"u8.ToArray()));
        Check(archive.ExtractAll(root).Count == 1, "Ordinary hard-link destination was not replaced.");
        Check(File.ReadAllText(sentinel) == "unchanged", "Existing hard link modified external data.");
        Check(File.ReadAllText(link) == "replacement", "Replacement did not reach the output directory.");
    }

    private static void CreateDirectoryLink(string link, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(link, target);
            return;
        }
        var info = new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        using var process = Process.Start(info)!;
        if (!process.WaitForExit(3_000))
        {
            process.Kill(entireProcessTree: true);
            throw new SkipTestException("Junction creation timed out.");
        }
        if (process.ExitCode != 0) throw new SkipTestException("Junction creation unavailable: " + process.StandardError.ReadToEnd());
    }

    private static void CheckPyc(string path, ReadOnlySpan<byte> body)
    {
        byte[] bytes = File.ReadAllBytes(path);
        Check(bytes.Length == 16 + body.Length, "Incorrect pyc header length.");
        Check(bytes.AsSpan(0, 4).SequenceEqual(PyInstallerArchive.PycMagic(312)), "Incorrect pyc magic.");
        Check(bytes.AsSpan(16).SequenceEqual(body), "Pyc body changed.");
    }

    internal static PyInstallerArchive CreateArchive(string path, params ArchiveItem[] entries)
    {
        using var output = new MemoryStream();
        using var toc = new MemoryStream();
        Span<byte> header = stackalloc byte[18];
        foreach (var entry in entries)
        {
            byte[] name = Encoding.UTF8.GetBytes(entry.Name + "\0");
            header.Clear();
            BinaryPrimitives.WriteInt32BigEndian(header, 18 + name.Length);
            BinaryPrimitives.WriteUInt32BigEndian(header[4..], (uint)output.Position);
            BinaryPrimitives.WriteUInt32BigEndian(header[8..], (uint)entry.Data.Length);
            BinaryPrimitives.WriteUInt32BigEndian(header[12..], (uint)entry.Data.Length);
            header[17] = (byte)entry.Type;
            toc.Write(header);
            toc.Write(name);
            output.Write(entry.Data);
        }
        uint tocOffset = (uint)output.Position;
        output.Write(toc.ToArray());
        byte[] cookie = new byte[88];
        new byte[] { 0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E }.CopyTo(cookie, 0);
        BinaryPrimitives.WriteUInt32BigEndian(cookie.AsSpan(8), (uint)output.Length + 88);
        BinaryPrimitives.WriteUInt32BigEndian(cookie.AsSpan(12), tocOffset);
        BinaryPrimitives.WriteInt32BigEndian(cookie.AsSpan(16), (int)toc.Length);
        BinaryPrimitives.WriteInt32BigEndian(cookie.AsSpan(20), 312);
        Encoding.ASCII.GetBytes("python312.dll").CopyTo(cookie, 24);
        output.Write(cookie);
        File.WriteAllBytes(path, output.ToArray());
        return PyInstallerArchive.Load(path);
    }

    private static byte[] CreatePyz(params PyzItem[] entries)
    {
        using var output = new MemoryStream();
        output.Write(new byte[] { (byte)'P', (byte)'Y', (byte)'Z', 0, 0xCB, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0 });
        var toc = new List<(PyzItem Entry, int Offset, int Length)>();
        foreach (var entry in entries)
        {
            using var compressed = new MemoryStream();
            using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true)) zlib.Write(entry.Data);
            byte[] bytes = compressed.ToArray();
            toc.Add((entry, (int)output.Position, bytes.Length));
            output.Write(bytes);
        }
        int offset = (int)output.Position;
        using (var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((byte)'[');
            writer.Write(toc.Count);
            foreach (var row in toc)
            {
                writer.Write((byte)')'); writer.Write((byte)2);
                writer.Write((byte)'u');
                byte[] name = Encoding.UTF8.GetBytes(row.Entry.Name);
                writer.Write(name.Length); writer.Write(name);
                writer.Write((byte)')'); writer.Write((byte)3);
                writer.Write((byte)'i'); writer.Write(row.Entry.Package ? 1 : 0);
                writer.Write((byte)'i'); writer.Write(row.Offset);
                writer.Write((byte)'i'); writer.Write(row.Length);
            }
        }
        byte[] result = output.ToArray();
        BinaryPrimitives.WriteInt32BigEndian(result.AsSpan(8), offset);
        return result;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string fileName, string existingFileName, IntPtr securityAttributes);

    internal sealed record ArchiveItem(string Name, byte[] Data, char Type = 'x');
    private sealed record PyzItem(string Name, bool Package, byte[] Data);
}
