using System.Runtime.InteropServices;
using System.Threading;
using System.Windows;

namespace VpnKillUI;

public partial class App : Application
{
    private static Mutex _single;
    private const string MutexName = "Local\\VpnKillUI_SingleInstance";
    private const string WakeName = "Local\\VpnKillUI_Wake";

    public App()
    {
        // Registered in the constructor, before any XAML is parsed: a shell
        // that dies silently is worse than one that says why.
        AppDomain.CurrentDomain.UnhandledException +=
            (_, e) => Dump(e.ExceptionObject as Exception);
        DispatcherUnhandledException += (_, e) => Dump(e.Exception);
    }

    private static void Dump(Exception ex)
    {
        if (ex == null) return;
        try
        {
            var path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(), "VpnKillUI-crash.txt");
            System.IO.File.WriteAllText(path,
                DateTime.Now + Environment.NewLine + ex);
        }
        catch { }
    }

    [DllImport("kernel32.dll")]
    private static extern int UnregisterApplicationRestart();

    protected override void OnStartup(StartupEventArgs e)
    {
        /* Windows offers to reopen whatever was on screen at shutdown.
           This window must never come back that way - the whole point is
           that it appears only when summoned from the tray. */
        try { UnregisterApplicationRestart(); } catch { }

        _single = new Mutex(true, MutexName, out bool created);
        if (!created)
        {
            // Already open: nudge the running window forward and step aside.
            try
            {
                using var wake = EventWaitHandle.OpenExisting(WakeName);
                wake.Set();
            }
            catch { }
            Shutdown();
            return;
        }

        StartWakeListener();
        base.OnStartup(e);
    }

    private void StartWakeListener()
    {
        var wake = new EventWaitHandle(false, EventResetMode.AutoReset, WakeName);
        var t = new Thread(() =>
        {
            while (true)
            {
                wake.WaitOne();
                Dispatcher.Invoke(() =>
                {
                    if (MainWindow == null) return;
                    if (MainWindow.WindowState == WindowState.Minimized)
                        MainWindow.WindowState = WindowState.Normal;
                    MainWindow.Show();
                    MainWindow.Activate();
                    MainWindow.Topmost = true;
                    MainWindow.Topmost = false;
                });
            }
        })
        { IsBackground = true };
        t.Start();
    }
}
