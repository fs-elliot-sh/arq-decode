using System.IO;
using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using ArqDecode.Core;
using ICSharpCode.AvalonEdit.Highlighting;
using ICSharpCode.AvalonEdit.Search;
using Microsoft.Win32;

namespace ArqDecode.Gui;

public partial class MainWindow : Window
{
    private const string ModuleTag = "*module*";
    private const string NativeOverviewTag = "*native-overview*";
    private const string NativeExportsTag = "*native-exports*";
    private const string CodeTag = "*code*";
    private const string RustCratesTag = "*rust-crates*";
    private const string RustModulesTag = "*rust-modules*";
    private const string RustPanicsTag = "*rust-panics*";
    private const string RustStringsTag = "*rust-strings*";

    private DecompiledModule? _module;
    private NativeModule? _native;
    private PyInstallerArchive? _archive;
    private byte[]? _pyzDataCache;
    private RustAnalysisResult? _rustResult;
    private string? _path;
    private LanguageResult? _lang;
    private string? _codeCache;
    private bool _isILMode = false;
    private object? _currentSelectedTag;
    private readonly SemaphoreSlim _managedDecompilerGate = new(1, 1);
    private long _loadVersion;
    private long _managedViewVersion;
    private bool _managedViewPending;
    private ManagedDisplay? _managedDisplay;
    private long _nativeViewVersion;
    private bool _nativeViewPending;
    private ProjectExportRequest? _projectExport;

    private sealed record ManagedDisplay(string Path, string Text, bool IsIL, bool Success);
    private sealed record ProjectExportRequest(DecompiledModule Module, long LoadVersion, long ViewVersion);

    public MainWindow()
    {
        InitializeComponent();
        var searchPanel = SearchPanel.Install(CodeEditor);
        if (string.Equals(CultureInfo.CurrentUICulture.TwoLetterISOLanguageName, "ru", StringComparison.OrdinalIgnoreCase))
            searchPanel.Localization = new RussianSearchLocalization();
        searchPanel.RegisterCommands(CommandBindings);

        Loaded += async (_, _) =>
        {
            if (App.MainWindow_Pending is { } pending)
                await LoadFileAsync(pending);
        };
    }

    private sealed class RussianSearchLocalization : ICSharpCode.AvalonEdit.Search.Localization
    {
        public override string MatchCaseText => "Учитывать регистр";
        public override string MatchWholeWordsText => "Только целые слова";
        public override string UseRegexText => "Регулярное выражение";
        public override string FindNextText => "Найти следующее (F3)";
        public override string FindPreviousText => "Найти предыдущее (Shift+F3)";
        public override string ErrorText => "Ошибка: ";
        public override string NoMatchesFoundText => "Совпадений не найдено";
    }

    // ---- drag & drop -------------------------------------------------------

    private void Window_DragEnter(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] { Length: > 0 } files)
            await LoadFileAsync(files[0]);
    }

    // ---- toolbar -----------------------------------------------------------

    private async void OpenBtn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Choose executable or assembly (.NET / Native / Python)",
            Filter = "Executables & Libraries (*.dll;*.exe;*.pyc)|*.dll;*.exe;*.pyc|All files (*.*)|*.*",
        };
        if (dlg.ShowDialog() == true)
            await LoadFileAsync(dlg.FileName);
    }

    private async void SaveBtn_Click(object sender, RoutedEventArgs e)
    {
        if (!SaveBtn.IsEnabled || _path is null || CodeEditor.Text.Length == 0) return;

        string sourcePath = _path;
        string text = CodeEditor.Text;
        (string title, string filter, string ext) format;
        if (_module is not null)
        {
            var display = _managedDisplay;
            if (display is null || !display.Success || string.IsNullOrWhiteSpace(display.Text)) return;
            sourcePath = display.Path;
            text = display.Text;
            format = display.IsIL
                ? ("Save CIL / IL Bytecode", "IL Assembly (*.il)|*.il|All files (*.*)|*.*", ".il")
                : ("Save Decompiled C#", "C# (*.cs)|*.cs|All files (*.*)|*.*", ".cs");
        }
        else
        {
            bool isRust = _lang?.Language == "Rust" || CodeHeader.Text.Contains("Rust", StringComparison.OrdinalIgnoreCase);
            bool viewingCode = CodeHeader.Text.StartsWith("Code", StringComparison.OrdinalIgnoreCase) ||
                               CodeHeader.Text.EndsWith(".py", StringComparison.OrdinalIgnoreCase) ||
                               CodeHeader.Text.EndsWith(".rs", StringComparison.OrdinalIgnoreCase);
            bool native = _native is not null;
            bool il = _isILMode;

            format =
                isRust      ? ("Save Rust Structure & Code", "Rust (*.rs)|*.rs|All files (*.*)|*.*", ".rs")
              : viewingCode ? ("Save Python code", "Python (*.py)|*.py|All files (*.*)|*.*", ".py")
              : il          ? ("Save CIL / IL Bytecode", "IL Assembly (*.il)|*.il|All files (*.*)|*.*", ".il")
              : native      ? ("Save Disassembly", "Assembly (*.asm)|*.asm|All files (*.*)|*.*", ".asm")
              :               ("Save C# Source", "C# (*.cs)|*.cs|All files (*.*)|*.*", ".cs");
        }

        var dlg = new SaveFileDialog
        {
            Title = format.title,
            Filter = format.filter,
            DefaultExt = format.ext,
            FileName = Path.GetFileNameWithoutExtension(sourcePath) + format.ext,
        };
        if (dlg.ShowDialog() != true) return;

        string filename = dlg.FileName;
        Busy(true, "Saving file...");
        try
        {
            await Task.Run(() => File.WriteAllText(filename, text, new UTF8Encoding(false)));
            StatusText.Text = $"File saved: {filename}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Save error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            Busy(false, null);
        }
    }

    private async void ProjectBtn_Click(object sender, RoutedEventArgs e)
    {
        var module = _module;
        if (module is null || _projectExport is not null) return;

        var request = new ProjectExportRequest(module, _loadVersion, _managedViewVersion);
        string sourcePath = module.Path;
        _projectExport = request;
        ProjectBtn.IsEnabled = false;
        try
        {
            var dlg = new OpenFolderDialog { Title = "Select destination folder for reconstructed project" };
            if (dlg.ShowDialog() != true) return;

            string target = Path.Combine(dlg.FolderName,
                Path.GetFileNameWithoutExtension(sourcePath) + ".decompiled");
            if (IsCurrentProjectExport(request))
                Busy(true, "Reconstructing Visual Studio project (.csproj)...");

            await Task.Run(() => Decompiler.DecompileToProject(sourcePath, target));
            if (!IsCurrentProjectExport(request)) return;
            StatusText.Text = $"Project successfully exported: {target}";
            MessageBox.Show($"Reconstruction complete:\n{target}", "Project exported",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            if (!IsCurrentProjectExport(request)) return;
            StatusText.Text = "Project export error";
            MessageBox.Show(ex.Message, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            bool current = IsCurrentProjectExport(request);
            _projectExport = null;
            ProjectBtn.IsEnabled = _module is not null;
            if (current) Busy(false, null);
        }
    }

    private bool IsCurrentProjectExport(ProjectExportRequest request) =>
        ReferenceEquals(request, _projectExport) &&
        IsCurrentManagedView(request.Module, request.LoadVersion, request.ViewVersion);

    private async void ILBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_module is null) return;
        _isILMode = !_isILMode;
        ILBtn.Content = _isILMode ? "📄 View C#" : "⚙️ View IL";

        if (_currentSelectedTag is TypeItem type)
        {
            await ShowTypeAsync(type);
        }
        else
        {
            await ShowWholeAsync();
        }
    }

    private void WordWrapBtn_Click(object sender, RoutedEventArgs e)
    {
        CodeEditor.WordWrap = !CodeEditor.WordWrap;
        WordWrapBtn.Foreground = CodeEditor.WordWrap ? new SolidColorBrush(Color.FromRgb(0x81, 0x8C, 0xF8)) : new SolidColorBrush(Color.FromRgb(0xE5, 0xE7, 0xEB));
    }

    // ---- loading -----------------------------------------------------------

    private async Task LoadFileAsync(string path)
    {
        if (!File.Exists(path)) { MessageBox.Show($"File not found:\n{path}"); return; }

        long loadVersion = ++_loadVersion;
        ++_managedViewVersion;
        _managedViewPending = false;
        ++_nativeViewVersion;
        _nativeViewPending = false;
        _managedDisplay = null;
        _module = null;
        _native = null;
        _archive = null;
        _pyzDataCache = null;
        _rustResult = null;
        _lang = null;
        _codeCache = null;
        _currentSelectedTag = null;
        _isILMode = false;
        _path = path;
        SaveBtn.IsEnabled = false;
        ProjectBtn.IsEnabled = false;
        ILBtn.Visibility = Visibility.Collapsed;
        FileTree.Items.Clear();
        ILBtn.Content = "⚙️ View IL";

        Busy(true, "Analyzing binary headers & architecture...");
        try
        {
            bool managed = await Task.Run(() => Decompiler.IsManaged(path));
            if (loadVersion != _loadVersion) return;

            if (managed)
                await LoadManagedAsync(path, loadVersion);
            else
                await LoadNativeAsync(path, loadVersion);
        }
        catch (Exception ex)
        {
            if (loadVersion != _loadVersion) return;
            MessageBox.Show(ex.Message, "Could not open binary", MessageBoxButton.OK, MessageBoxImage.Error);
            StatusText.Text = "Error analyzing file";
        }
        finally
        {
            if (loadVersion == _loadVersion) Busy(false, null);
        }
    }

    private async Task LoadManagedAsync(string path, long loadVersion)
    {
        var module = await Task.Run(() => DecompiledModule.Load(path));
        if (loadVersion != _loadVersion) return;
        var info = await Task.Run(() => Decompiler.GetInfo(path));
        if (loadVersion != _loadVersion) return;
        _module = module;

        PopulateManagedTree(module);

        Title = $"Arq Decode — {Path.GetFileName(path)} [.NET Managed]";
        FileBadge.Visibility = Visibility.Visible;
        FileBadgeIcon.Text = "📦";
        FileBadgeText.Text = Path.GetFileName(path);
        FileBadgeDetail.Text = $" • {info.TargetFramework} ({info.Machine})";

        StatusText.Text = $"{info.AssemblyName} {info.Version}  •  {info.TargetFramework}  •  {module.Types.Count:N0} types  •  {info.Size:N0} bytes";
        StatusInfo.Text = $"{info.Size:N0} bytes • {module.Types.Count} types";
        TreeItemCount.Text = $"{module.Types.Count} types";

        SaveBtn.IsEnabled = false;
        ProjectBtn.IsEnabled = _projectExport is null;
        ILBtn.Visibility = Visibility.Visible;

        await ShowWholeAsync();
    }

    private async Task LoadNativeAsync(string path, long loadVersion)
    {
        var native = await Task.Run(() => NativeModule.Load(path));
        if (loadVersion != _loadVersion) return;
        var language = await Task.Run(() => LanguageDetector.Detect(path));
        if (loadVersion != _loadVersion) return;
        _native = native;
        _lang = language;

        // PyInstaller detection
        if (PyInstallerArchive.Looks(path))
        {
            try
            {
                var archive = await Task.Run(() => PyInstallerArchive.Load(path));
                if (loadVersion != _loadVersion) return;
                _archive = archive;
                var pyzEntry = archive.Entries.FirstOrDefault(e => e.IsPyzArchive);
                if (pyzEntry is not null)
                {
                    var pyzData = await Task.Run(() => archive.GetData(pyzEntry));
                    if (loadVersion != _loadVersion) return;
                    _pyzDataCache = pyzData;
                }
            }
            catch { }
        }
        if (loadVersion != _loadVersion) return;

        // Rust structure analysis
        if (_lang.Language == "Rust" || RustAnalyzer.LooksLikeRust(path))
        {
            Busy(true, "Analyzing Rust structures, crates & symbols...");
            try
            {
                var rustResult = await Task.Run(() => RustAnalyzer.Analyze(path));
                if (loadVersion != _loadVersion) return;
                _rustResult = rustResult;
            }
            catch { }
        }
        if (loadVersion != _loadVersion) return;

        PopulateNativeTree(native);

        Title = $"Arq Decode — {Path.GetFileName(path)} [{_lang.Language}]";
        FileBadge.Visibility = Visibility.Visible;
        FileBadgeIcon.Text = _lang.Language == "Rust" ? "🦀" : (_lang.CanExtractCode ? "🐍" : "⚙️");
        FileBadgeText.Text = Path.GetFileName(path);
        FileBadgeDetail.Text = $" • {_lang.Detail} ({(native.Is64Bit ? "x64" : "x86")})";

        StatusText.Text = $"{_lang.Language} • {_lang.Detail} • {(native.Is64Bit ? "x64" : "x86")} • {(native.IsDll ? "DLL" : "EXE")} • {native.Sections.Count} sections • {native.Imports.Sum(d => d.Functions.Count)} imports";
        StatusInfo.Text = $"{new FileInfo(path).Length:N0} bytes • {native.Sections.Count} sections";
        TreeItemCount.Text = $"{native.Sections.Count} sects";

        SaveBtn.IsEnabled = false;
        SaveBtn.Content = _lang.Language == "Rust" ? "💾 Save .rs" : (_lang.CanExtractCode ? "💾 Save .py" : "💾 Save .asm");
        ProjectBtn.IsEnabled = false;
        ILBtn.Visibility = Visibility.Collapsed;

        if (_lang.CanExtractCode)
            await ShowCodeAsync();
        else
            await ShowNativeOverviewAsync(native);
    }

    // ---- managed tree ------------------------------------------------------

    private void PopulateManagedTree(DecompiledModule module)
    {
        FileTree.Items.Clear();

        var root = new TreeViewItem
        {
            Header = BuildTreeHeader("📦", "Whole Module", $"({module.Types.Count} types)"),
            Tag = ModuleTag,
            IsExpanded = true
        };
        FileTree.Items.Add(root);

        foreach (var ns in module.Namespaces)
        {
            var nsNode = new TreeViewItem
            {
                Header = BuildTreeHeader("🏷️", string.IsNullOrEmpty(ns) ? "(global namespace)" : ns, ""),
                IsExpanded = true
            };

            foreach (var t in module.Types.Where(t => t.Namespace == ns))
            {
                nsNode.Items.Add(new TreeViewItem
                {
                    Header = BuildTreeHeader("🔷", t.Name, ""),
                    Tag = t
                });
            }
            root.Items.Add(nsNode);
        }
    }

    // ---- native tree -------------------------------------------------------

    private void PopulateNativeTree(NativeModule native)
    {
        FileTree.Items.Clear();

        FileTree.Items.Add(new TreeViewItem
        {
            Header = BuildTreeHeader("🧩", "PE Analysis & Hashes", ""),
            Tag = NativeOverviewTag,
            IsExpanded = true,
        });

        // Recovered Code & Modules
        if (_rustResult is not null)
        {
            var rustRoot = new TreeViewItem
            {
                Header = BuildTreeHeader("🦀", "Reconstructed Rust Code", "main"),
                Tag = CodeTag,
                IsExpanded = true,
            };
            FileTree.Items.Add(rustRoot);

            var cratesNode = new TreeViewItem
            {
                Header = BuildTreeHeader("📦", "Crates & Dependencies", $"({_rustResult.Crates.Count})"),
                Tag = RustCratesTag
            };
            FileTree.Items.Add(cratesNode);

            var sourceNode = new TreeViewItem
            {
                Header = BuildTreeHeader("📂", "Source Hierarchy", $"({_rustResult.SourceFiles.Count} files)"),
                Tag = RustModulesTag
            };
            FileTree.Items.Add(sourceNode);

            var panicsNode = new TreeViewItem
            {
                Header = BuildTreeHeader("⚠️", "Panics & Assertions", $"({_rustResult.PanicPoints.Count})"),
                Tag = RustPanicsTag
            };
            FileTree.Items.Add(panicsNode);

            var stringsNode = new TreeViewItem
            {
                Header = BuildTreeHeader("💬", "Extracted Strings", $"({_rustResult.ExtractedStrings.Count})"),
                Tag = RustStringsTag
            };
            FileTree.Items.Add(stringsNode);
        }
        else if (_lang is { CanExtractCode: true })
        {
            var codeRoot = new TreeViewItem
            {
                Header = BuildTreeHeader("💻", $"Recovered Code ({_lang.Language})", "main"),
                Tag = CodeTag,
                IsExpanded = true,
            };
            FileTree.Items.Add(codeRoot);

            // Add PYZ module browser if present
            if (_pyzDataCache is not null && _archive is not null)
            {
                var pyzEntries = PyInstallerArchive.ReadPyzEntries(_pyzDataCache);
                if (pyzEntries.Count > 0)
                {
                    var pyzRoot = new TreeViewItem
                    {
                        Header = BuildTreeHeader("📦", "PYZ Archive Modules", $"({pyzEntries.Count})"),
                        IsExpanded = false,
                    };
                    foreach (var pyzEntry in pyzEntries.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        string icon = pyzEntry.IsPackage ? "📁" : "🐍";
                        pyzRoot.Items.Add(new TreeViewItem
                        {
                            Header = BuildTreeHeader(icon, pyzEntry.Name, pyzEntry.IsPackage ? "[pkg]" : ""),
                            Tag = pyzEntry,
                        });
                    }
                    FileTree.Items.Add(pyzRoot);
                }
            }
        }

        // Sections with Entropy Ratings
        var sectionsNode = new TreeViewItem
        {
            Header = BuildTreeHeader("⚙️", "Sections & Entropy", $"({native.Sections.Count})"),
            IsExpanded = true
        };
        foreach (var s in native.Sections)
        {
            string status = s.IsPackedOrEncrypted ? "⚠️ PACKED" : "";
            string icon = s.IsExecutable ? "⚡" : "▫️";
            sectionsNode.Items.Add(new TreeViewItem
            {
                Header = BuildTreeHeader(icon, s.Name, $"[{s.Flags}] H={s.Entropy:F2} {status}"),
                Tag = s,
            });
        }
        FileTree.Items.Add(sectionsNode);

        // Imports
        if (native.Imports.Count > 0)
        {
            var importsNode = new TreeViewItem
            {
                Header = BuildTreeHeader("📥", "Imports", $"({native.Imports.Count} DLLs)"),
                IsExpanded = false
            };
            foreach (var d in native.Imports)
            {
                var dllNode = new TreeViewItem
                {
                    Header = BuildTreeHeader("▶", d.DllName, $"({d.Functions.Count})"),
                    Tag = d
                };
                foreach (var f in d.Functions)
                    dllNode.Items.Add(new TreeViewItem { Header = BuildTreeHeader("•", f, "") });
                importsNode.Items.Add(dllNode);
            }
            FileTree.Items.Add(importsNode);
        }

        // Exports
        if (native.Exports.Count > 0)
        {
            FileTree.Items.Add(new TreeViewItem
            {
                Header = BuildTreeHeader("📤", "Exports", $"({native.Exports.Count})"),
                Tag = NativeExportsTag,
            });
        }
    }

    private static StackPanel BuildTreeHeader(string icon, string title, string detail)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal };
        sp.Children.Add(new TextBlock { Text = icon, Margin = new Thickness(0, 0, 6, 0), FontSize = 12 });
        sp.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.Medium });
        if (!string.IsNullOrEmpty(detail))
        {
            sp.Children.Add(new TextBlock
            {
                Text = " " + detail,
                Foreground = detail.Contains("PACKED") ? new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)) : new SolidColorBrush(Color.FromRgb(0x9C, 0xA3, 0xAF)),
                FontSize = 11,
                Margin = new Thickness(4, 0, 0, 0)
            });
        }
        return sp;
    }

    // ---- selection ---------------------------------------------------------

    private async void FileTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (e.NewValue is not TreeViewItem item) return;
        _currentSelectedTag = item.Tag;

        switch (item.Tag)
        {
            case TypeItem type when _module is not null:
                await ShowTypeAsync(type);
                break;
            case string s when s == ModuleTag && _module is not null:
                await ShowWholeAsync();
                break;
            case PeSection section when _native is not null:
                await ShowSectionAsync(section);
                break;
            case ImportedDll dll when _native is not null:
                await ShowImportedDllAsync(dll);
                break;
            case string s when s == NativeOverviewTag && _native is not null:
                await ShowNativeOverviewAsync(_native);
                break;
            case string s when s == NativeExportsTag && _native is not null:
                await ShowNativeExportsAsync(_native);
                break;
            case string s when s == RustCratesTag && _rustResult is not null:
                ShowRustCrates();
                break;
            case string s when s == RustModulesTag && _rustResult is not null:
                ShowRustModules();
                break;
            case string s when s == RustPanicsTag && _rustResult is not null:
                ShowRustPanics();
                break;
            case string s when s == RustStringsTag && _rustResult is not null:
                ShowRustStrings();
                break;
            case string s when s == CodeTag:
                await ShowCodeAsync();
                break;
            case PyzEntry pyzEntry when _pyzDataCache is not null && _archive is not null:
                await ShowPyzEntryAsync(pyzEntry);
                break;
        }
    }

    // ---- managed display ---------------------------------------------------

    private Task ShowWholeAsync() => ShowManagedAsync(null);

    private Task ShowTypeAsync(TypeItem type) => ShowManagedAsync(type);

    private bool IsCurrentManagedView(DecompiledModule module, long loadVersion, long viewVersion) =>
        loadVersion == _loadVersion && viewVersion == _managedViewVersion && ReferenceEquals(module, _module);

    private async Task ShowManagedAsync(TypeItem? type)
    {
        var module = _module;
        if (module is null) return;
        bool il = _isILMode;
        long loadVersion = _loadVersion;
        long viewVersion = ++_managedViewVersion;
        _managedViewPending = true;
        string title = type is null ? "Whole Module"
            : string.IsNullOrEmpty(type.Namespace) ? type.Name : $"{type.Namespace}.{type.Name}";
        bool acquired = false;

        Busy(true, il ? $"Disassembling {title} to IL..." : $"Decompiling {title} to C#...");
        try
        {
            await _managedDecompilerGate.WaitAsync();
            acquired = true;
            if (!IsCurrentManagedView(module, loadVersion, viewVersion)) return;

            string code = await Task.Run(() => type is null
                ? (il ? module.DecompileWholeToIL() : module.DecompileWhole())
                : (il ? module.DecompileTypeToIL(type) : module.DecompileType(type)));
            if (!IsCurrentManagedView(module, loadVersion, viewVersion)) return;

            bool success = !string.IsNullOrWhiteSpace(code) &&
                !(il && type is not null && code == $"; IL disassembly for type '{type.Name}' not found.");
            if (string.IsNullOrWhiteSpace(code)) code = "; No code was produced for this view.";
            var display = new ManagedDisplay(module.Path, code, il, success);
            SetCode(il ? $"{title} (IL Bytecode)" : $"{title} (decompiled C#)", code,
                success ? (il ? "IL" : "C#") : "text", il ? "⚙️" : "📦", display);
            StatusText.Text = success ? "Ready" : "Decompilation error";
        }
        catch (Exception ex)
        {
            if (!IsCurrentManagedView(module, loadVersion, viewVersion)) return;
            string error = $"; Error decompiling {title}: {ex.Message}";
            SetCode(title, error, "text", "❌", new ManagedDisplay(module.Path, error, il, false));
            StatusText.Text = "Decompilation error";
        }
        finally
        {
            if (acquired) _managedDecompilerGate.Release();
            if (IsCurrentManagedView(module, loadVersion, viewVersion))
            {
                _managedViewPending = false;
                Busy(false, null);
            }
        }
    }

    // ---- recovered high-level code (Python, Rust, ...) --------------------

    private long BeginNativeView(bool pending)
    {
        long viewVersion = ++_nativeViewVersion;
        _nativeViewPending = pending;
        if (!pending) Busy(false, "Ready");
        return viewVersion;
    }

    private bool IsCurrentNativeView(NativeModule? native, long loadVersion, long viewVersion) =>
        loadVersion == _loadVersion && viewVersion == _nativeViewVersion &&
        ReferenceEquals(native, _native) && _module is null;

    private void CompleteNativeView(NativeModule? native, long loadVersion, long viewVersion)
    {
        if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
        _nativeViewPending = false;
        Busy(false, null);
    }

    private async Task ShowCodeAsync()
    {
        if (_path is null || _lang is null) return;

        string path = _path;
        var language = _lang;
        var native = _native;
        var rustResult = _rustResult;
        string? cachedCode = _codeCache;
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(cachedCode is null);
        bool isRust = language.Language == "Rust";
        string syntax = isRust ? "C#" : "Python";
        string icon = isRust ? "🦀" : "💻";

        if (cachedCode is not null)
        {
            SetCode($"Code — {language.Language}", cachedCode, syntax, icon);
            return;
        }

        Busy(true, $"Recovering {language.Language} structure and code...");
        try
        {
            string code = await Task.Run(() => RecoverCode(path, rustResult));
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            _codeCache = code;
            SetCode($"Code — {language.Language}", code, syntax, icon);
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode($"Code — {language.Language}", $"; Code recovery error: {ex.Message}", "text", "❌");
            StatusText.Text = "Code recovery error";
        }
        finally
        {
            CompleteNativeView(native, loadVersion, viewVersion);
        }
    }

    private async Task ShowPyzEntryAsync(PyzEntry pyzEntry)
    {
        if (_pyzDataCache is null || _archive is null) return;
        var native = _native;
        byte[] pyzData = _pyzDataCache;
        int pyVers = _archive.PythonVersion;
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(true);
        Busy(true, $"Decompiling PYZ module {pyzEntry.Name}...");
        try
        {
            string code = await Task.Run(() =>
            {
                byte[] pyc = PyInstallerArchive.GetPyzEntryPyc(pyzData, pyzEntry, pyVers);
                string outText = PythonCodeRecovery.DecompilePyc(pyc, TimeSpan.FromSeconds(30));
                if (outText.Trim().Length > 0) return outText;
                return $"# Extracted bytecode for {pyzEntry.Name}.pyc ({pyc.Length:N0} bytes)\r\n# pycdc decompiler not found.";
            });
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode(pyzEntry.Name, code, "Python", pyzEntry.IsPackage ? "📁" : "🐍");
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode(pyzEntry.Name, $"; Error extracting PYZ module: {ex.Message}", "text", "❌");
            StatusText.Text = "PYZ extraction error";
        }
        finally { CompleteNativeView(native, loadVersion, viewVersion); }
    }

    private void ShowRustCrates()
    {
        if (_rustResult is null) return;
        BeginNativeView(false);
        var sb = new StringBuilder();
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// 📦 CRATES & DEPENDENCIES ({_rustResult.Crates.Count})");
        if (_rustResult.RustcCommit is not null)
            sb.AppendLine($"// Compiler commit: rustc {_rustResult.RustcCommit}");
        if (_rustResult.PdbName is not null)
            sb.AppendLine($"// Debug PDB: {_rustResult.PdbName}");
        sb.AppendLine("// =============================================================================\r\n");

        sb.AppendLine("[dependencies]");
        foreach (var c in _rustResult.Crates)
        {
            sb.AppendLine($"{c.Name,-30} = \"{c.Version}\"");
        }
        SetCode("Crates & Dependencies", sb.ToString(), "C#", "📦");
    }

    private void ShowRustModules()
    {
        if (_rustResult is null) return;
        BeginNativeView(false);
        var sb = new StringBuilder();
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// 📂 RECONSTRUCTED SOURCE HIERARCHY ({_rustResult.SourceFiles.Count} files)");
        sb.AppendLine("// =============================================================================\r\n");

        foreach (var f in _rustResult.SourceFiles)
        {
            sb.AppendLine($"// • {f}");
        }
        SetCode("Source Hierarchy", sb.ToString(), "C#", "📂");
    }

    private void ShowRustPanics()
    {
        if (_rustResult is null) return;
        BeginNativeView(false);
        var sb = new StringBuilder();
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// ⚠️ RECOVERED PANIC LOCATIONS & ASSERTIONS ({_rustResult.PanicPoints.Count})");
        sb.AppendLine("// =============================================================================\r\n");

        foreach (var p in _rustResult.PanicPoints)
        {
            sb.AppendLine($"// Location: {p.File}");
            sb.AppendLine($"// Assert  : {p.Message}");
            sb.AppendLine($"assert!(/* {p.Message} */);");
            sb.AppendLine();
        }
        SetCode("Panics & Assertions", sb.ToString(), "C#", "⚠️");
    }

    private void ShowRustStrings()
    {
        if (_rustResult is null) return;
        BeginNativeView(false);
        var sb = new StringBuilder();
        sb.AppendLine("// =============================================================================");
        sb.AppendLine($"// 💬 EMBEDDED STRINGS ({_rustResult.ExtractedStrings.Count} strings from .rdata)");
        sb.AppendLine("// =============================================================================\r\n");

        int i = 0;
        foreach (var s in _rustResult.ExtractedStrings)
        {
            string esc = s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", " ");
            sb.AppendLine($"pub const STR_{i++}: &str = \"{esc}\";");
        }
        SetCode("Extracted Strings", sb.ToString(), "C#", "💬");
    }

    private static string RecoverCode(string path, RustAnalysisResult? rustResult)
    {
        if (rustResult is not null)
            return rustResult.ReconstructedCode;

        if (RustAnalyzer.LooksLikeRust(path))
            return RustAnalyzer.Analyze(path).ReconstructedCode;

        if (!PyInstallerArchive.Looks(path))
            return "; No extractable high-level code for this file type.";

        var archive = PyInstallerArchive.Load(path);
        string? python = PythonCodeRecovery.FindPython(archive.PythonVersion);

        var scripts = archive.UserScripts.ToList();
        if (scripts.Count == 0)
            return "; PyInstaller archive found, but it has no user scripts to recover.";

        var sb = new StringBuilder();
        sb.Append("# ════════════════════════════════════════════════════════════════\r\n");
        sb.Append("# Recovered from PyInstaller archive — Python ").Append(archive.PythonVersionText).Append("\r\n");
        sb.Append("# ").Append(scripts.Count).Append(" user script(s). ")
          .Append(python is null
              ? "Decompiled via native pycdc engine."
              : $"Recovered via {Path.GetFileName(python)} / pycdc.")
          .Append("\r\n");
        sb.Append("# ════════════════════════════════════════════════════════════════\r\n\r\n");

        foreach (var s in scripts)
        {
            var rec = PythonCodeRecovery.Recover(archive, s, python);
            sb.Append("# ──── ").Append(s.Name).Append("  [").Append(rec.Kind).Append("] ────\r\n\r\n");
            sb.Append(rec.Text).Append("\r\n\r\n");
        }
        return sb.ToString();
    }

    // ---- native display ----------------------------------------------------

    private async Task ShowSectionAsync(PeSection section)
    {
        var native = _native;
        if (native is null) return;
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(section.IsExecutable);
        if (!section.IsExecutable)
        {
            string status = section.IsPackedOrEncrypted ? "⚠️ High entropy — possibly encrypted or compressed payload" : "Normal";
            SetCode($"Section {section.Name}",
                $"; Section '{section.Name}' [{section.Flags}] is not executable — nothing to disassemble.\r\n" +
                $"; VirtualAddress = 0x{section.VirtualAddress:X}\r\n" +
                $"; VirtualSize    = {section.VirtualSize:N0}\r\n" +
                $"; RawSize        = {section.RawSize:N0}\r\n" +
                $"; Entropy        = {section.Entropy:F2} ({status})\r\n", "text", "▫️");
            return;
        }

        Busy(true, $"Disassembling section {section.Name}...");
        try
        {
            string listing = await Task.Run(() => native.Disassemble(section, maxInstructions: 50_000));
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode($"Disassembly: {section.Name}", listing, "text", "⚡");
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode($"Disassembly: {section.Name}", $"; Disassembly failed: {ex.Message}", "text", "❌");
            StatusText.Text = "Disassembly error";
        }
        finally { CompleteNativeView(native, loadVersion, viewVersion); }
    }

    private async Task ShowImportedDllAsync(ImportedDll dll)
    {
        var native = _native;
        if (native is null) return;
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(true);
        Busy(true, $"Loading imports for {dll.DllName}...");
        try
        {
            string listing = await Task.Run(() =>
            {
                var sb = new StringBuilder();
                sb.Append("; Imports from ").Append(dll.DllName).Append("  (")
                  .Append(dll.Functions.Count).Append(" functions)\r\n\r\n");
                foreach (var f in dll.Functions)
                    sb.Append("    • ").Append(f).Append("\r\n");
                return sb.ToString();
            });
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode($"Imports: {dll.DllName}", listing, "text", "📥");
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode($"Imports: {dll.DllName}", $"; Import listing failed: {ex.Message}", "text", "❌");
            StatusText.Text = "Import listing error";
        }
        finally { CompleteNativeView(native, loadVersion, viewVersion); }
    }

    private async Task ShowNativeExportsAsync(NativeModule native)
    {
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(true);
        Busy(true, "Loading exported functions...");
        try
        {
            string listing = await Task.Run(() =>
            {
                var sb = new StringBuilder();
                sb.Append("; Exported functions (").Append(native.Exports.Count).Append(")\r\n\r\n");
                foreach (var e in native.Exports)
                    sb.Append("    ✦ ").Append(e).Append("\r\n");
                return sb.ToString();
            });
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode("Exports", listing, "text", "📤");
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode("Exports", $"; Export listing failed: {ex.Message}", "text", "❌");
            StatusText.Text = "Export listing error";
        }
        finally { CompleteNativeView(native, loadVersion, viewVersion); }
    }

    private async Task ShowNativeOverviewAsync(NativeModule native)
    {
        var language = _lang;
        long loadVersion = _loadVersion;
        long viewVersion = BeginNativeView(true);
        Busy(true, "Generating PE overview and entropy analysis...");
        try
        {
            string overview = await Task.Run(() => native.GetSummary(language));
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode("PE Analysis & Hashes", overview, "text", "🧩");
            StatusText.Text = "Ready";
        }
        catch (Exception ex)
        {
            if (!IsCurrentNativeView(native, loadVersion, viewVersion)) return;
            SetCode("PE Analysis & Hashes", $"; PE overview failed: {ex.Message}", "text", "❌");
            StatusText.Text = "PE overview error";
        }
        finally { CompleteNativeView(native, loadVersion, viewVersion); }
    }

    // ---- shared ------------------------------------------------------------

    private void SetCode(string header, string code, string lang = "text", string icon = "📝", ManagedDisplay? managedDisplay = null)
    {
        // A previous non-managed view can finish after a managed file was opened.
        if (_module is not null && managedDisplay is null) return;

        _managedDisplay = managedDisplay;
        if (_module is not null)
        {
            SaveBtn.IsEnabled = managedDisplay is { Success: true } && !string.IsNullOrWhiteSpace(managedDisplay.Text);
            SaveBtn.Content = managedDisplay?.IsIL == true ? "Save IL" : "Save C#";
        }
        else
        {
            SaveBtn.IsEnabled = code.Length > 0;
        }

        CodeHeader.Text = header;
        CodeHeaderIcon.Text = icon;
        CodeEditor.Text = code;
        CodeEditor.ScrollToHome();

        try
        {
            CodeEditor.SyntaxHighlighting = HighlightingManager.Instance.GetDefinition(lang);
        }
        catch
        {
            CodeEditor.SyntaxHighlighting = null;
        }

        LangTagText.Text = lang.ToUpperInvariant();
        LineCountText.Text = $"{CodeEditor.LineCount:N0} lines";
    }

    private void Busy(bool busy, string? status)
    {
        if (!busy && (_managedViewPending || _nativeViewPending ||
            (_projectExport is { } export && IsCurrentProjectExport(export)))) return;
        Cursor = busy ? Cursors.Wait : null;
        StatusDot.Fill = busy ? new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)) : new SolidColorBrush(Color.FromRgb(0x10, 0xB9, 0x81));
        if (status is not null) StatusText.Text = status;
    }
}
