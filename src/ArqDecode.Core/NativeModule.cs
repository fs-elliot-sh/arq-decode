using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using Iced.Intel;
using PEMachine = System.Reflection.PortableExecutable.Machine;

namespace ArqDecode.Core;

/// <summary>One PE section (.text, .data, ...).</summary>
public sealed record PeSection(
    string Name,
    uint VirtualAddress,
    uint VirtualSize,
    uint RawPointer,
    uint RawSize,
    SectionCharacteristics Characteristics,
    double Entropy = 0.0)
{
    public bool IsExecutable => (Characteristics & SectionCharacteristics.MemExecute) != 0;
    public bool IsReadable => (Characteristics & SectionCharacteristics.MemRead) != 0;
    public bool IsWritable => (Characteristics & SectionCharacteristics.MemWrite) != 0;
    public bool IsPackedOrEncrypted => Entropy >= 7.2;

    public string Flags =>
        $"{(IsReadable ? 'R' : '-')}{(IsWritable ? 'W' : '-')}{(IsExecutable ? 'X' : '-')}";
}

/// <summary>A DLL this module imports, with the function names/ordinals pulled from it.</summary>
public sealed record ImportedDll(string DllName, IReadOnlyList<string> Functions);

/// <summary>
/// A native (unmanaged) PE image: headers, sections, imports/exports, and x86/x64
/// disassembly via Iced. This is the counterpart to <see cref="DecompiledModule"/>
/// for files that are NOT .NET assemblies.
/// </summary>
public sealed class NativeModule
{
    private readonly byte[] _image;
    private readonly long _fileLength;

    private NativeModule(string path, byte[] image, long fileLength)
    {
        Path = path;
        _image = image;
        _fileLength = fileLength;
    }

    public string Path { get; }
    public bool Is64Bit { get; private init; }
    public string Machine { get; private init; } = "";
    public bool CanDisassemble { get; private init; }   // false for ARM etc.
    public ulong ImageBase { get; private init; }
    public uint EntryPointRva { get; private init; }
    public string Subsystem { get; private init; } = "";
    public bool IsDll { get; private init; }
    public string Md5 { get; private init; } = "";
    public string Sha256 { get; private init; } = "";
    public string Imphash { get; private set; } = "";
    public IReadOnlyList<PeSection> Sections { get; private init; } = [];
    public IReadOnlyList<ImportedDll> Imports { get; private set; } = [];
    public IReadOnlyList<string> Exports { get; private set; } = [];

    /// <summary>The primary executable section (usually .text), if any.</summary>
    public PeSection? CodeSection =>
        Sections.FirstOrDefault(s => s.IsExecutable && s.Name == ".text")
        ?? Sections.FirstOrDefault(s => s.IsExecutable);

    // ---- loading -----------------------------------------------------------

    /// <summary>Load a native PE. Throws <see cref="Decompiler.DecodeException"/> if it is a .NET assembly.</summary>
    public static NativeModule Load(string path)
    {
        Decompiler.RequireFile(path);
        if (Decompiler.IsManaged(path))
            throw new Decompiler.DecodeException(
                $"'{System.IO.Path.GetFileName(path)}' is a .NET assembly — use the decompiler, not the native view.");

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        long fileLength = fs.Length;

        using var pe = new PEReader(fs);
        var headers = pe.PEHeaders;
        var coff = headers.CoffHeader;
        var opt = headers.PEHeader
            ?? throw new Decompiler.DecodeException("file has no PE optional header (not a valid PE image).");

        bool is64 = opt.Magic == PEMagic.PE32Plus;
        string machine = coff.Machine.ToString();
        bool canDisasm = coff.Machine is PEMachine.I386 or PEMachine.Amd64;

        long peEnd = opt.SizeOfHeaders;
        foreach (var s in headers.SectionHeaders)
        {
            long sEnd = (long)s.PointerToRawData + s.SizeOfRawData;
            if (sEnd > peEnd) peEnd = sEnd;
        }

        // Memory optimization: read only the PE image portion (headers + sections),
        // avoiding loading gigabytes of overlay data (e.g. PyInstaller bundles) into RAM.
        long readLen = Math.Min(fileLength, Math.Max(peEnd, 64 * 1024L));
        if (readLen > 128 * 1024 * 1024)
            readLen = Math.Min(fileLength, 128 * 1024 * 1024);

        byte[] image = new byte[readLen];
        fs.Seek(0, SeekOrigin.Begin);
        fs.ReadExactly(image);

        var sections = new List<PeSection>();
        foreach (var s in headers.SectionHeaders)
        {
            double entropy = CalculateEntropy(image, s.PointerToRawData, s.SizeOfRawData);
            sections.Add(new PeSection(
                s.Name,
                (uint)s.VirtualAddress,
                (uint)s.VirtualSize,
                (uint)s.PointerToRawData,
                (uint)s.SizeOfRawData,
                s.SectionCharacteristics,
                entropy));
        }

        var hashes = FileHashes.Compute(path);

        var module = new NativeModule(path, image, fileLength)
        {
            Is64Bit = is64,
            Machine = machine,
            CanDisassemble = canDisasm,
            ImageBase = opt.ImageBase,
            EntryPointRva = (uint)opt.AddressOfEntryPoint,
            Subsystem = opt.Subsystem.ToString(),
            IsDll = (coff.Characteristics & Characteristics.Dll) != 0,
            Sections = sections,
            Md5 = hashes.Md5,
            Sha256 = hashes.Sha256,
        };

        module.Imports = module.ReadImports(opt);
        module.Exports = module.ReadExports(opt);
        module.Imphash = CalculateImphash(module.Imports);
        return module;
    }

    private static double CalculateEntropy(byte[] data, long offset, long length)
    {
        if (length <= 0 || offset < 0 || offset + length > data.Length) return 0.0;
        int[] counts = new int[256];
        for (long i = 0; i < length; i++)
            counts[data[offset + i]]++;

        double entropy = 0.0;
        double len = length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / len;
            entropy -= p * Math.Log2(p);
        }
        return Math.Round(entropy, 2);
    }

    private static string CalculateImphash(IReadOnlyList<ImportedDll> imports)
    {
        if (imports.Count == 0) return "";
        var list = new List<string>();
        foreach (var d in imports)
        {
            string dll = d.DllName.ToLowerInvariant();
            string ext = System.IO.Path.GetExtension(dll);
            if (ext is ".dll" or ".sys" or ".ocx")
                dll = System.IO.Path.GetFileNameWithoutExtension(dll);

            foreach (var fn in d.Functions)
            {
                if (fn.StartsWith('#') && fn.Contains("(ordinal)"))
                {
                    string ordNum = fn[1..fn.IndexOf(' ')];
                    list.Add($"{dll}.ord{ordNum}");
                }
                else
                {
                    list.Add($"{dll}.{fn.ToLowerInvariant()}");
                }
            }
        }
        if (list.Count == 0) return "";
        string joined = string.Join(",", list);
        byte[] hash = MD5.HashData(Encoding.ASCII.GetBytes(joined));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    // ---- RVA helpers -------------------------------------------------------

    /// <summary>Convert a relative virtual address to a file offset, or -1 if unmapped.</summary>
    private long RvaToOffset(uint rva)
    {
        foreach (var s in Sections)
        {
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize))
            {
                long delta = rva - s.VirtualAddress;
                if (delta < s.RawSize) return s.RawPointer + delta;
                return -1; // in virtual-only padding, no file bytes
            }
        }
        return -1;
    }

    private uint ReadU32(long offset)
    {
        if (offset < 0 || offset + 4 > _fileLength) return 0;
        if (offset + 4 <= _image.Length)
            return BitConverter.ToUInt32(_image, (int)offset);

        try
        {
            using var fs = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Seek(offset, SeekOrigin.Begin);
            byte[] buf = new byte[4];
            fs.ReadExactly(buf);
            return BitConverter.ToUInt32(buf, 0);
        }
        catch { return 0; }
    }

    private string ReadAsciiZ(uint rva, int maxLen = 512)
    {
        long off = RvaToOffset(rva);
        if (off < 0 || off >= _fileLength) return "";
        var sb = new StringBuilder();

        if (off + maxLen <= _image.Length)
        {
            for (int i = 0; i < maxLen && off + i < _image.Length; i++)
            {
                byte b = _image[(int)(off + i)];
                if (b == 0) break;
                sb.Append((char)b);
            }
            return sb.ToString();
        }

        try
        {
            using var fs = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Seek(off, SeekOrigin.Begin);
            for (int i = 0; i < maxLen; i++)
            {
                int b = fs.ReadByte();
                if (b <= 0) break;
                sb.Append((char)b);
            }
        }
        catch { }
        return sb.ToString();
    }

    // ---- imports -----------------------------------------------------------

    private IReadOnlyList<ImportedDll> ReadImports(PEHeader opt)
    {
        var dir = opt.ImportTableDirectory;
        if (dir.Size == 0) return [];

        var result = new List<ImportedDll>();
        try
        {
            long baseOff = RvaToOffset((uint)dir.RelativeVirtualAddress);
            if (baseOff < 0) return [];

            for (int i = 0; ; i++)
            {
                long entry = baseOff + i * 20L;
                uint originalFirstThunk = ReadU32(entry + 0);   // ILT rva
                uint nameRva = ReadU32(entry + 12);
                uint firstThunk = ReadU32(entry + 16);          // IAT rva
                if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                string dllName = ReadAsciiZ(nameRva);
                uint thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
                var funcs = ReadThunks(thunkRva);
                result.Add(new ImportedDll(string.IsNullOrEmpty(dllName) ? "(unknown)" : dllName, funcs));

                if (i > 4096) break; // safety
            }
        }
        catch { /* malformed table -> return what we have */ }
        return result;
    }

    private IReadOnlyList<string> ReadThunks(uint thunkRva)
    {
        var names = new List<string>();
        if (thunkRva == 0) return names;

        long off = RvaToOffset(thunkRva);
        if (off < 0) return names;

        int step = Is64Bit ? 8 : 4;
        ulong ordinalFlag = Is64Bit ? 0x8000_0000_0000_0000UL : 0x8000_0000UL;

        for (int i = 0; i < 65536; i++)
        {
            long p = off + (long)i * step;
            if (p + step > _fileLength) break;

            ulong val;
            if (p + step <= _image.Length)
            {
                val = Is64Bit ? BitConverter.ToUInt64(_image, (int)p) : BitConverter.ToUInt32(_image, (int)p);
            }
            else
            {
                try
                {
                    using var fs = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    fs.Seek(p, SeekOrigin.Begin);
                    byte[] buf = new byte[step];
                    fs.ReadExactly(buf);
                    val = Is64Bit ? BitConverter.ToUInt64(buf, 0) : BitConverter.ToUInt32(buf, 0);
                }
                catch { break; }
            }

            if (val == 0) break;

            if ((val & ordinalFlag) != 0)
            {
                names.Add($"#{val & 0xFFFF} (ordinal)");
            }
            else
            {
                uint hintNameRva = (uint)(val & 0xFFFF_FFFFUL);
                string name = ReadAsciiZ(hintNameRva + 2);
                names.Add(string.IsNullOrEmpty(name) ? "(unnamed)" : name);
            }
        }
        return names;
    }

    // ---- exports -----------------------------------------------------------

    private IReadOnlyList<string> ReadExports(PEHeader opt)
    {
        var dir = opt.ExportTableDirectory;
        if (dir.Size == 0) return [];

        var result = new List<string>();
        try
        {
            long baseOff = RvaToOffset((uint)dir.RelativeVirtualAddress);
            if (baseOff < 0) return [];

            uint numberOfNames = ReadU32(baseOff + 24);
            uint addressOfNames = ReadU32(baseOff + 32);
            long namesOff = RvaToOffset(addressOfNames);
            if (namesOff < 0) return [];

            uint cap = Math.Min(numberOfNames, 65536);
            for (uint i = 0; i < cap; i++)
            {
                uint nameRva = ReadU32(namesOff + i * 4L);
                string name = ReadAsciiZ(nameRva);
                if (!string.IsNullOrEmpty(name)) result.Add(name);
            }
        }
        catch { /* malformed table -> return what we have */ }
        return result;
    }

    // ---- disassembly -------------------------------------------------------

    /// <summary>
    /// Disassemble a section to a text listing (address | bytes | instruction).
    /// </summary>
    public string Disassemble(PeSection section, int maxInstructions = 100_000, uint? startRva = null)
    {
        if (!CanDisassemble)
            return $"; Disassembly not supported for machine '{Machine}'.\r\n" +
                   "; Arq Decode disassembles x86 (I386) and x64 (Amd64) only.\r\n";

        if (section.RawSize == 0 || section.RawPointer == 0)
            return $"; Section '{section.Name}' has no raw data to disassemble.\r\n";

        uint skip = 0;
        if (startRva is { } rva && rva >= section.VirtualAddress &&
            rva < section.VirtualAddress + Math.Max(section.VirtualSize, section.RawSize))
        {
            skip = rva - section.VirtualAddress;
        }

        long start = section.RawPointer + skip;
        int len = (int)Math.Min(section.RawSize - skip, (uint)Math.Max(0, _fileLength - start));
        if (len <= 0) return $"; Section '{section.Name}' is out of file bounds.\r\n";

        var code = new byte[len];
        if (start + len <= _image.Length)
        {
            Array.Copy(_image, (int)start, code, 0, len);
        }
        else
        {
            try
            {
                using var fs = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                fs.Seek(start, SeekOrigin.Begin);
                fs.ReadExactly(code);
            }
            catch
            {
                return $"; Section '{section.Name}' could not be read from disk.\r\n";
            }
        }

        ulong startVA = ImageBase + section.VirtualAddress + skip;
        int bitness = Is64Bit ? 64 : 32;

        var reader = new ByteArrayCodeReader(code);
        var decoder = Iced.Intel.Decoder.Create(bitness, reader, startVA, DecoderOptions.None);

        var formatter = new IntelFormatter();
        formatter.Options.FirstOperandCharIndex = 10;
        formatter.Options.HexPrefix = "0x";
        formatter.Options.HexSuffix = null;
        formatter.Options.SpaceAfterOperandSeparator = true;

        var sb = new StringBuilder();
        sb.Append("; ").Append(section.Name).Append("  base=0x").Append(startVA.ToString("X"))
          .Append("  bytes=").Append(len).Append("  (").Append(bitness).Append("-bit)\r\n\r\n");

        var output = new StringOutput();
        var instr = new Instruction();
        int count = 0;
        while (decoder.IP < startVA + (ulong)len)
        {
            decoder.Decode(out instr);
            formatter.Format(instr, output);
            string text = output.ToStringAndReset();

            int instrOffset = (int)(instr.IP - startVA);
            var hex = new StringBuilder(instr.Length * 2);
            for (int i = 0; i < instr.Length && instrOffset + i < code.Length; i++)
                hex.Append(code[instrOffset + i].ToString("x2"));

            sb.Append(instr.IP.ToString("X16")).Append("  ")
              .Append(hex.ToString().PadRight(20)).Append("  ")
              .Append(instr.IsInvalid ? "(bad)" : text).Append("\r\n");

            if (++count >= maxInstructions)
            {
                sb.Append("\r\n; ... truncated at ").Append(maxInstructions).Append(" instructions.\r\n");
                break;
            }
        }
        return sb.ToString();
    }

    /// <summary>Disassemble the code section that contains the entry point.</summary>
    public string DisassembleEntryPoint(int maxInstructions = 200)
    {
        var section = Sections.FirstOrDefault(s =>
            EntryPointRva >= s.VirtualAddress &&
            EntryPointRva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize) &&
            s.IsExecutable) ?? CodeSection;

        if (section is null) return "; No executable section found.\r\n";
        return Disassemble(section, maxInstructions, startRva: EntryPointRva);
    }

    /// <summary>Generates a comprehensive summary report of the PE binary.</summary>
    public string GetSummary(LanguageResult? lang = null)
    {
        var sb = new StringBuilder();
        sb.Append("═══════════════════════════════════════════════════════════════════\r\n");
        sb.Append("                  ARQ DECODE — PE ANALYSIS REPORT                  \r\n");
        sb.Append("═══════════════════════════════════════════════════════════════════\r\n\r\n");

        sb.Append($"File        : {System.IO.Path.GetFileName(Path)}\r\n");
        sb.Append($"Path        : {Path}\r\n");
        sb.Append($"Size        : {_fileLength:N0} bytes\r\n");
        if (lang is not null)
            sb.Append($"Language    : {lang.Language} ({lang.Detail})\r\n");

        sb.Append($"Format      : {(IsDll ? "DLL (Dynamic Link Library)" : "EXE (Executable)")}\r\n");
        sb.Append($"Machine     : {Machine} ({(Is64Bit ? "64-bit x64" : "32-bit x86")})\r\n");
        sb.Append($"Subsystem   : {Subsystem}\r\n");
        sb.Append($"ImageBase   : 0x{ImageBase:X}\r\n");
        sb.Append($"EntryPoint  : 0x{EntryPointRva:X} (RVA)\r\n");
        if (!string.IsNullOrEmpty(Md5))
            sb.Append($"MD5         : {Md5}\r\n");
        if (!string.IsNullOrEmpty(Sha256))
            sb.Append($"SHA-256     : {Sha256}\r\n");
        if (!string.IsNullOrEmpty(Imphash))
            sb.Append($"Imphash     : {Imphash}\r\n");

        sb.Append("\r\n───────────────────────────────────────────────────────────────────\r\n");
        sb.Append("SECTIONS (Entropy >= 7.2 indicates packed/encrypted content):\r\n");
        sb.Append("───────────────────────────────────────────────────────────────────\r\n");
        sb.Append($"  {"Name",-9} {"Flags",-6} {"VirtAddr",-12} {"RawSize",-10} {"Entropy",-8} Status\r\n");
        foreach (var s in Sections)
        {
            string status = s.IsPackedOrEncrypted ? "⚠️ PACKED / ENCRYPTED" : "Normal";
            sb.Append($"  {s.Name,-9} {s.Flags,-6} 0x{s.VirtualAddress,-10:X} {s.RawSize,-10:N0} {s.Entropy,-8:F2} {status}\r\n");
        }

        sb.Append("\r\n───────────────────────────────────────────────────────────────────\r\n");
        sb.Append($"IMPORTS ({Imports.Count} DLLs, {Imports.Sum(d => d.Functions.Count)} functions):\r\n");
        sb.Append("───────────────────────────────────────────────────────────────────\r\n");
        foreach (var d in Imports)
        {
            sb.Append($"  ▶ {d.DllName} ({d.Functions.Count} funcs)\r\n");
            foreach (var f in d.Functions.Take(10))
                sb.Append($"      • {f}\r\n");
            if (d.Functions.Count > 10)
                sb.Append($"      ... (+{d.Functions.Count - 10} more)\r\n");
        }

        if (Exports.Count > 0)
        {
            sb.Append("\r\n───────────────────────────────────────────────────────────────────\r\n");
            sb.Append($"EXPORTS ({Exports.Count} functions):\r\n");
            sb.Append("───────────────────────────────────────────────────────────────────\r\n");
            foreach (var e in Exports.Take(30))
                sb.Append($"  ✦ {e}\r\n");
            if (Exports.Count > 30)
                sb.Append($"  ... (+{Exports.Count - 30} more)\r\n");
        }

        return sb.ToString();
    }
}
