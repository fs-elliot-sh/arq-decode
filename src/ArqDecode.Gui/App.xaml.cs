using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace ArqDecode.Gui;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Never let an unexpected error kill the window silently.
        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show(args.Exception.Message, "Arq Decode — ошибка",
                MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        // If launched with a file argument (e.g. drag onto the exe), open it.
        if (e.Args.Length > 0 && File.Exists(e.Args[0]))
            MainWindow_Pending = e.Args[0];
    }

    /// <summary>Path passed on the command line, opened once the main window is ready.</summary>
    public static string? MainWindow_Pending { get; private set; }
}
