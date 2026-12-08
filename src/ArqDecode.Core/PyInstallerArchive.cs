using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace ArqDecode.Core;

/// <summary>One entry in a PyInstaller CArchive table of contents.</summary>
public sealed record PyEntry(
    char TypeCode,
    string Name,
    uint Offset,
    uint CompressedLen,
    uint UncompressedLen,
    bool Compressed)
{
    /// <summary>Human label for the typecode.</summary>
    public string Kind => TypeCode switch
    {
        's' => "script (source)",
        'm' => "module",
        'M' => "package",
        'b' => "binary (dll/pyd)",
        'z' => "PYZ archive",
        'Z' => "PYZ archive",
        'x' => "data",
        'd' => "dependency",
        'o' => "runtime option",
        _ => $"'{TypeCode}'",
    };

    /// <summary>True for Python code entries whose bytes are a marshalled code object.</summary>
    public bool IsPythonCode => TypeCode is 's' or 'm' or 'M';

    /// <summary>True for embedded PYZ archive entries.</summary>
    public bool IsPyzArchive => TypeCode is 'z' or 'Z';
}

/// <summary>One entry inside an embedded PyInstaller PYZ archive.</summary>
public sealed record PyzEntry(string Name, int TypeCode, long Offset, int Length)
{
    public bool IsPackage => TypeCode == 1; // PYZ_ITEM_PKG
}

/// <summary>
/// Reads a PyInstaller "onefile"/"onedir" CArchive appended to an .exe and extracts
/// its members. The bytes of script/module entries are marshalled Python code objects;
/// we wrap them in a valid .pyc header so external decompilers can read them.
/// Pure C# — always works for extraction regardless of whether Python is installed.
/// </summary>
public sealed class PyInstallerArchive
{
    // CArchive cookie magic (PyInstaller MAGIC).
    private static readonly byte[] Magic = [0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E]; // "MEI\f\v\n\v\x0e"
    private const int CookieSize = 8 + 4 + 4 + 4 + 4 + 64; // magic + pkgLen + tocOff + tocLen + pyvers + pylib(64) = 88 bytes

    // Search window at the tail of the file for the magic cookie (standard is last 64-128 KB).
    private const int MaxCookieSearchTailSize = 128 * 1024;

    private readonly string _filePath;
    private readonly long _fileLength;
    private readonly long _archiveStart;

    private PyInstallerArchive(string filePath, long fileLength, long archiveStart, int pyVers, string pyDll, IReadOnlyList<PyEntry> toc)
    {
        _filePath = filePath;
        _fileLength = fileLength;
        _archiveStart = archiveStart;
        PythonVersion = pyVers;
        PythonDll = pyDll;
        Entries = toc;
    }

    public int PythonVersion { get; }             // e.g. 312
    public string PythonDll { get; }              // e.g. python312.dll
    public IReadOnlyList<PyEntry> Entries { get; }

    public string PythonVersionText =>
        PythonVersion > 0 ? $"{PythonVersion / 100}.{PythonVersion % 100}" : "unknown";

    /// <summary>Entry-point scripts (typecode 's'), excluding PyInstaller's own bootstrap.</summary>
    public IEnumerable<PyEntry> UserScripts
    {
        get
        {
            var scripts = Entries.Where(e => e.TypeCode == 's' &&
                                             !e.Name.StartsWith("pyi") && !e.Name.StartsWith("pyimod")).ToList();
            if (scripts.Count > 0) return scripts;

            // Fallback: if no 's' entries found, look for candidate user modules ('m')
            return Entries.Where(e => e.TypeCode == 'm' &&
                                      !e.Name.StartsWith("pyi") && !e.Name.StartsWith("pyimod") &&
                                      !e.Name.StartsWith('_'));
        }
    }

    /// <summary>True if the file looks like a PyInstaller archive (tail-scan only, memory-efficient).</summary>
    public static bool Looks(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return TryFindCookie(fs, out _);
        }
        catch { return false; }
    }

    public static PyInstallerArchive Load(string path)
    {
        Decompiler.RequireFile(path);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        long fileLength = fs.Length;

        if (!TryFindCookie(fs, out long cookiePos))
            throw new Decompiler.DecodeException("not a PyInstaller archive (magic cookie not found).");

        // Cookie is big-endian: magic(8) pkgLen(u32) tocOffset(u32) tocLen(i32) pyvers(i32) pylib(64s)
        byte[] cookieBytes = new byte[CookieSize];
        fs.Seek(cookiePos, SeekOrigin.Begin);
        fs.ReadExactly(cookieBytes);

        var span = cookieBytes.AsSpan();
        uint pkgLen = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(8, 4));
        uint tocOffset = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(12, 4));
        int tocLen = BinaryPrimitives.ReadInt32BigEndian(span.Slice(16, 4));
        int pyVers = BinaryPrimitives.ReadInt32BigEndian(span.Slice(20, 4));
        string pyDll = Encoding.ASCII.GetString(span.Slice(24, 64)).TrimEnd('\0');

        long archiveStart = cookiePos + CookieSize - pkgLen;
        long tocStart = archiveStart + tocOffset;
        if (archiveStart < 0 || tocStart < 0 || tocLen <= 0 || tocLen > 64 * 1024 * 1024 || tocStart + tocLen > fileLength)
            throw new Decompiler.DecodeException("PyInstaller archive is malformed (bad offsets or corrupt TOC length).");

        byte[] tocData = new byte[tocLen];
        fs.Seek(tocStart, SeekOrigin.Begin);
        fs.ReadExactly(tocData);

        var toc = ParseToc(tocData, 0, tocLen);
        return new PyInstallerArchive(path, fileLength, archiveStart, pyVers, pyDll, toc);
    }

    private static bool TryFindCookie(Stream stream, out long pos)
    {
        pos = -1;
        long len = stream.Length;
        if (len < CookieSize) return false;

        // Search within the tail of the file where the cookie is guaranteed to reside
        int tailSize = (int)Math.Min(len, MaxCookieSearchTailSize);
        long searchStart = len - tailSize;

        byte[] tail = new byte[tailSize];
        stream.Seek(searchStart, SeekOrigin.Begin);
        stream.ReadExactly(tail);

        var span = tail.AsSpan();
        int offset = 0;
        int lastHit = -1;

        // Scan backwards using SIMD LastIndexOf
        while (offset <= span.Length - Magic.Length)
        {
            int idx = span.Slice(offset).IndexOf(Magic);
            if (idx < 0) break;
            lastHit = offset + idx;
            offset += idx + 1;
        }

        if (lastHit >= 0)
        {
            long candidate = searchStart + lastHit;
            if (candidate + CookieSize <= len)
            {
                pos = candidate;
                return true;
            }
        }

        return false;
    }

    private static List<PyEntry> ParseToc(byte[] data, long tocStart, int tocLen)
    {
        // Each entry (big-endian): entryLen(i32) offset(u32) clen(u32) ulen(u32) cflag(u8) type(1 char) name(rest)
        var list = new List<PyEntry>();
        long p = tocStart;
        long end = tocStart + tocLen;
        const int hdr = 4 + 4 + 4 + 4 + 1 + 1;

        while (p + hdr <= end && p + hdr <= data.Length)
        {
            var span = data.AsSpan((int)p);
            int entryLen = BinaryPrimitives.ReadInt32BigEndian(span.Slice(0, 4));
            if (entryLen < hdr || p + entryLen > end || p + entryLen > data.Length) break;

            uint offset = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(4, 4));
            uint clen = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(8, 4));
            uint ulen = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(12, 4));
            byte cflag = span[16];
            char type = (char)span[17];
            int nameLen = entryLen - hdr;
            string name = nameLen > 0 ? Encoding.UTF8.GetString(span.Slice(hdr, nameLen)).TrimEnd('\0') : "";

            list.Add(new PyEntry(type, name, offset, clen, ulen, cflag != 0));
            p += entryLen;
        }
        return list;
    }

    /// <summary>Raw (decompressed) bytes for an entry — reads directly from file without loading entire binary.</summary>
    public byte[] GetData(PyEntry e)
    {
        long start = _archiveStart + e.Offset;
        if (start < 0 || start + e.CompressedLen > _fileLength)
            throw new Decompiler.DecodeException($"entry '{e.Name}' is out of file bounds.");

        var raw = new byte[e.CompressedLen];
        using (var fs = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            fs.Seek(start, SeekOrigin.Begin);
            fs.ReadExactly(raw);
        }

        try
        {
            return e.Compressed ? ZlibDecompress(raw) : raw;
        }
        catch (Exception ex)
        {
            throw new Decompiler.DecodeException($"failed to decompress entry '{e.Name}': {ex.Message}");
        }
    }

    /// <summary>Wrap a marshalled code object in a valid .pyc header so decompilers can read it.</summary>
    public byte[] ToPyc(PyEntry e)
    {
        if (!e.IsPythonCode)
            throw new Decompiler.DecodeException($"entry '{e.Name}' is not Python code.");

        byte[] body = GetData(e);
        return WrapInPycHeader(body, PythonVersion);
    }

    /// <summary>Wraps raw marshaled bytecode into a valid .pyc file with version-specific magic.</summary>
    public static byte[] WrapInPycHeader(byte[] body, int pyVersion, byte[]? customMagic = null)
    {
        byte[] magic = customMagic ?? PycMagic(pyVersion);

        // Python 3.7+ .pyc header = magic(4) + bitfield(4) + mtime(4) + srcsize(4) = 16 bytes.
        // 3.3-3.6 = magic(4) + mtime(4) + srcsize(4) = 12 bytes.
        bool hasBitField = pyVersion >= 307;
        int headerLen = hasBitField ? 16 : 12;
        var pyc = new byte[headerLen + body.Length];
        Array.Copy(magic, 0, pyc, 0, 4);
        Array.Copy(body, 0, pyc, headerLen, body.Length);
        return pyc;
    }

    /// <summary>
    /// Extract every member to <paramref name="targetDir"/>; Python code becomes .pyc.
    /// If an embedded PYZ archive is present, its individual modules are unpacked as well.
    /// </summary>
    public IReadOnlyList<string> ExtractAll(string targetDir)
    {
        string root = PrepareExtractionRoot(targetDir);
        var written = new List<string>();

        foreach (var e in Entries)
        {
            try
            {
                string relativePath = ValidateExtractionName(e.Name, isModuleName: false);
                if (e.IsPythonCode) relativePath += ".pyc";
                string outPath = GetContainedExtractionPath(root, relativePath);
                byte[] data = GetData(e);

                WriteExtractedFile(outPath, e.IsPythonCode ? WrapInPycHeader(data, PythonVersion) : data);
                written.Add(Path.Combine(targetDir, relativePath));

                // If this is a PYZ archive ('z' or 'Z'), unpack its internal modules too
                if (e.IsPyzArchive)
                {
                    string unpackName = Path.GetFileNameWithoutExtension(outPath) + "_extracted";
                    ValidateExtractionSegment(unpackName);
                    string unpackPath = GetContainedExtractionPath(root, unpackName);
                    CheckExtractionPath(unpackPath, isDirectory: true);
                    var pyzFiles = ExtractPyz(data, Path.Combine(targetDir, unpackName), PythonVersion);
                    written.AddRange(pyzFiles);
                }
            }
            catch { /* skip a single bad entry, keep going */ }
        }
        return written;
    }

    /// <summary>
    /// Unpacks all individual Python modules and packages from a PYZ archive (ZlibArchive).
    /// </summary>
    public static IReadOnlyList<string> ExtractPyz(byte[] pyzData, string targetDir, int fallbackPythonVersion)
    {
        var written = new List<string>();
        if (pyzData.Length < 12) return written;

        // PYZ header: magic(4) b"PYZ\0" + py_magic(4) + toc_offset(4, big-endian)
        if (pyzData[0] != 'P' || pyzData[1] != 'Y' || pyzData[2] != 'Z' || pyzData[3] != 0)
            return written;

        byte[] pyMagic = [pyzData[4], pyzData[5], pyzData[6], pyzData[7]];
        int tocOffset = BinaryPrimitives.ReadInt32BigEndian(pyzData.AsSpan(8, 4));
        if (tocOffset <= 0 || tocOffset >= pyzData.Length) return written;

        var entries = ParsePyzToc(pyzData, tocOffset);
        if (entries.Count == 0) return written;

        string root = PrepareExtractionRoot(targetDir);

        foreach (var entry in entries)
        {
            try
            {
                string relativePath = ValidateExtractionName(entry.Name, isModuleName: true);
                relativePath = entry.IsPackage
                    ? Path.Combine(relativePath, "__init__.pyc")
                    : relativePath + ".pyc";
                string outPath = GetContainedExtractionPath(root, relativePath);
                if (entry.Offset < 0 || entry.Length <= 0 || entry.Offset > pyzData.LongLength - entry.Length)
                    continue;

                var compressed = new byte[entry.Length];
                Array.Copy(pyzData, entry.Offset, compressed, 0, entry.Length);
                byte[] bytecode = ZlibDecompress(compressed);
                byte[] pyc = WrapInPycHeader(bytecode, fallbackPythonVersion, pyMagic);

                WriteExtractedFile(outPath, pyc);
                written.Add(Path.Combine(targetDir, relativePath));
            }
            catch
            {
                // Skip single corrupted module in PYZ
            }
        }

        return written;
    }

    private static string ValidateExtractionName(string name, bool isModuleName)
    {
        if (string.IsNullOrWhiteSpace(name) || name[0] is '/' or '\\' || Path.IsPathRooted(name))
            throw new InvalidDataException("Archive entry must have a relative name.");

        string[] segments = isModuleName ? name.Split('.') : name.Replace('\\', '/').Split('/');
        foreach (string segment in segments) ValidateExtractionSegment(segment);
        return string.Join(Path.DirectorySeparatorChar, segments);
    }

    private static void ValidateExtractionSegment(string segment)
    {
        if (segment.Length == 0 || segment is "." or ".." || segment.EndsWith('.') || segment.EndsWith(' '))
            throw new InvalidDataException("Archive entry contains an unsafe path component.");

        foreach (char c in segment)
            if (char.IsControl(c) || "<>:\"/\\|?*".Contains(c))
                throw new InvalidDataException("Archive entry contains an invalid path character.");

        string basename = segment.Split('.')[0].TrimEnd(' ');
        if (basename.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("CLOCK$", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
            basename.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase) ||
            (basename.Length == 4 &&
             (basename.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
              basename.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
             basename[3] is >= '1' and <= '9' or '¹' or '²' or '³'))
            throw new InvalidDataException("Archive entry uses a reserved device name.");
    }

    private static string GetContainedExtractionPath(string root, string relativePath)
    {
        string fullPath = Path.GetFullPath(Path.Combine(root, relativePath));
        string prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!fullPath.StartsWith(prefix, comparison))
            throw new InvalidDataException("Archive entry escapes the extraction directory.");
        return fullPath;
    }

    private static string PrepareExtractionRoot(string targetDir)
    {
        try
        {
            string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDir));
            EnsureExtractionDirectory(root);
            return root;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   NotSupportedException or System.Security.SecurityException)
        {
            throw new IOException($"Cannot prepare extraction directory '{targetDir}': {ex.Message}", ex);
        }
    }

    private static void CheckExtractionPath(string fullPath, bool isDirectory)
    {
        var paths = new Stack<string>();
        for (string? path = fullPath; path is not null; path = Path.GetDirectoryName(path))
            paths.Push(path);

        while (paths.Count > 0)
        {
            string path = paths.Pop();
            FileAttributes attributes;
            try { attributes = File.GetAttributes(path); }
            catch (FileNotFoundException) { continue; }
            catch (DirectoryNotFoundException) { continue; }

            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException($"Extraction path contains a reparse point: '{path}'.");

            bool requiresDirectory = paths.Count > 0 || isDirectory;
            if (((attributes & FileAttributes.Directory) != 0) != requiresDirectory)
                throw new IOException($"Extraction path has an unexpected file type: '{path}'.");
        }
    }

    private static void EnsureExtractionDirectory(string directory)
    {
        CheckExtractionPath(directory, isDirectory: true);
        Directory.CreateDirectory(directory);
        CheckExtractionPath(directory, isDirectory: true);
    }

    private static void WriteExtractedFile(string outPath, byte[] data)
    {
        CheckExtractionPath(outPath, isDirectory: false);
        string parent = Path.GetDirectoryName(outPath)!;
        EnsureExtractionDirectory(parent);
        string temporaryPath = Path.Combine(parent, $".arqdecode-{Guid.NewGuid():N}.tmp");
        bool temporaryCreated = false;
        try
        {
            using (var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                temporaryCreated = true;
                output.Write(data);
            }

            CheckExtractionPath(outPath, isDirectory: false);
            File.Move(temporaryPath, outPath, overwrite: true);
            temporaryCreated = false;
        }
        finally
        {
            if (temporaryCreated)
            {
                try { File.Delete(temporaryPath); }
                catch { /* leave cleanup failures without masking the extraction error */ }
            }
        }
    }

    /// <summary>Reads table of contents of an embedded PYZ archive.</summary>
    public static IReadOnlyList<PyzEntry> ReadPyzEntries(byte[] pyzData)
    {
        if (pyzData.Length < 12) return [];
        if (pyzData[0] != 'P' || pyzData[1] != 'Y' || pyzData[2] != 'Z' || pyzData[3] != 0)
            return [];
        int tocOffset = BinaryPrimitives.ReadInt32BigEndian(pyzData.AsSpan(8, 4));
        if (tocOffset <= 0 || tocOffset >= pyzData.Length) return [];
        return ParsePyzToc(pyzData, tocOffset);
    }

    /// <summary>Extracts a single PYZ entry into a valid .pyc byte array.</summary>
    public static byte[] GetPyzEntryPyc(byte[] pyzData, PyzEntry entry, int pyVersion)
    {
        var compressed = new byte[entry.Length];
        Array.Copy(pyzData, entry.Offset, compressed, 0, entry.Length);
        byte[] bytecode = ZlibDecompress(compressed);
        byte[] pyMagic = [pyzData[4], pyzData[5], pyzData[6], pyzData[7]];
        return WrapInPycHeader(bytecode, pyVersion, pyMagic);
    }

    /// <summary>
    /// Parses the marshalled Python TOC list from a PYZ archive in pure C#.
    /// </summary>
    private static List<PyzEntry> ParsePyzToc(byte[] data, int tocOffset)
    {
        var results = new List<PyzEntry>();
        try
        {
            var parser = new PyMarshalReader(data, tocOffset);
            object? root = parser.ReadObject();
            if (root is List<object> list)
            {
                foreach (var item in list)
                {
                    if (item is object[] tuple && tuple.Length == 2)
                    {
                        string name = tuple[0]?.ToString() ?? "";
                        if (tuple[1] is object[] inner && inner.Length >= 3)
                        {
                            int typeCode = Convert.ToInt32(inner[0]);
                            long offset = Convert.ToInt64(inner[1]);
                            int len = Convert.ToInt32(inner[2]);
                            results.Add(new PyzEntry(name, typeCode, offset, len));
                        }
                    }
                }
            }
        }
        catch
        {
            // Fail gracefully on non-standard marshal layouts
        }
        return results;
    }

    // Map Python version (e.g. 312) to its .pyc magic number (first 4 bytes).
    public static byte[] PycMagic(int ver) => ver switch
    {
        313 => [0xF3, 0x0D, 0x0D, 0x0A],
        312 => [0xCB, 0x0D, 0x0D, 0x0A],
        311 => [0xA7, 0x0D, 0x0D, 0x0A],
        310 => [0x6F, 0x0D, 0x0D, 0x0A],
        309 => [0x61, 0x0D, 0x0D, 0x0A],
        308 => [0x55, 0x0D, 0x0D, 0x0A],
        307 => [0x42, 0x0D, 0x0D, 0x0A],
        306 => [0x33, 0x0D, 0x0D, 0x0A],
        _ => [0xCB, 0x0D, 0x0D, 0x0A], // default to 3.12
    };

    public static byte[] ZlibDecompress(byte[] input)
    {
        using var src = new MemoryStream(input);
        try
        {
            using var z = new ZLibStream(src, CompressionMode.Decompress);
            using var outMs = new MemoryStream();
            z.CopyTo(outMs);
            return outMs.ToArray();
        }
        catch
        {
            // Fallback for raw deflate if RFC 1950 zlib header is absent
            src.Position = 0;
            using var def = new DeflateStream(src, CompressionMode.Decompress);
            using var outMs = new MemoryStream();
            def.CopyTo(outMs);
            return outMs.ToArray();
        }
    }

    /// <summary>
    /// Lightweight parser for Python marshal streams used in PYZ TOCs.
    /// Pure C# implementation supporting Python 3 marshal data types.
    /// </summary>
    private sealed class PyMarshalReader(byte[] data, int start)
    {
        private readonly byte[] _data = data;
        private int _pos = start;
        private readonly List<object?> _refs = [];

        public object? ReadObject()
        {
            if (_pos >= _data.Length) return null;
            byte raw = _data[_pos++];
            bool flagRef = (raw & 0x80) != 0;
            char tag = (char)(raw & 0x7F);

            int refIdx = -1;
            if (flagRef)
            {
                refIdx = _refs.Count;
                _refs.Add(null);
            }

            object? result = null;
            switch (tag)
            {
                case '[': // list
                {
                    if (_pos + 4 > _data.Length) return null;
                    int count = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_pos, 4)); _pos += 4;
                    var list = new List<object>(Math.Max(0, count));
                    if (flagRef) _refs[refIdx] = list;
                    for (int i = 0; i < count; i++)
                    {
                        var obj = ReadObject();
                        if (obj is not null) list.Add(obj);
                    }
                    result = list;
                    break;
                }
                case '(': // tuple
                {
                    if (_pos + 4 > _data.Length) return null;
                    int count = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_pos, 4)); _pos += 4;
                    var arr = new object[Math.Max(0, count)];
                    if (flagRef) _refs[refIdx] = arr;
                    for (int i = 0; i < count; i++) arr[i] = ReadObject()!;
                    result = arr;
                    break;
                }
                case ')': // small tuple
                {
                    if (_pos >= _data.Length) return null;
                    int count = _data[_pos++];
                    var arr = new object[count];
                    if (flagRef) _refs[refIdx] = arr;
                    for (int i = 0; i < count; i++) arr[i] = ReadObject()!;
                    result = arr;
                    break;
                }
                case 'z': case 'A': // short ascii
                {
                    if (_pos >= _data.Length) return null;
                    int len = _data[_pos++];
                    if (_pos + len > _data.Length) return null;
                    string s = Encoding.ASCII.GetString(_data, _pos, len); _pos += len;
                    result = s;
                    if (flagRef) _refs[refIdx] = result;
                    break;
                }
                case 's': case 'u': case 'a': case 't': // string / unicode / interned
                {
                    if (_pos + 4 > _data.Length) return null;
                    int len = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_pos, 4)); _pos += 4;
                    if (len < 0 || _pos + len > _data.Length) return null;
                    string s = Encoding.UTF8.GetString(_data, _pos, len); _pos += len;
                    result = s;
                    if (flagRef) _refs[refIdx] = result;
                    break;
                }
                case 'i': // int32
                {
                    if (_pos + 4 > _data.Length) return null;
                    int val = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_pos, 4)); _pos += 4;
                    result = val;
                    if (flagRef) _refs[refIdx] = result;
                    break;
                }
                case 'I': // int64
                {
                    if (_pos + 8 > _data.Length) return null;
                    long val = BinaryPrimitives.ReadInt64LittleEndian(_data.AsSpan(_pos, 8)); _pos += 8;
                    result = val;
                    if (flagRef) _refs[refIdx] = result;
                    break;
                }
                case 'r': // reference
                {
                    if (_pos + 4 > _data.Length) return null;
                    int idx = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_pos, 4)); _pos += 4;
                    result = (idx >= 0 && idx < _refs.Count) ? _refs[idx] : null;
                    break;
                }
                case 'N': result = null; break;
                case 'T': result = true; break;
                case 'F': result = false; break;
                default:
                    // Stop on unknown tag
                    return null;
            }
            return result;
        }
    }
}
