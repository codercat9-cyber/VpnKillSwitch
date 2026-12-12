using System.Collections.ObjectModel;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace VpnKillUI;

public partial class MainWindow : Window
{
    private readonly DaemonClient _client = new();
    private readonly DispatcherTimer _timer = new();
    private readonly ObservableCollection<AdapterVm> _adapters = new();
    private readonly ObservableCollection<LogVm> _log = new();

    private bool _busy;
    private int _logNext;
    private int _tick;
    private long _lastVer = -1;
    private string _adapterSignature = "";
    private string _pinnedIface = "";
    private bool _settingsLoaded;
    private bool _sysProxyOn;
    private bool _listening;
    private int _port = 1080;

    // palette, mirrored from App.xaml so code can pick colours too
    private static readonly Color CGood = Color.FromRgb(0x34, 0xD3, 0x99);
    private static readonly Color CWarn = Color.FromRgb(0xFB, 0xBF, 0x24);
    private static readonly Color CBad = Color.FromRgb(0xF8, 0x71, 0x71);
    private static readonly Color CIdle = Color.FromRgb(0x7A, 0x87, 0x9C);
    private static readonly Color CAccent = Color.FromRgb(0x8B, 0x5C, 0xF6);

    public MainWindow()
    {
        InitializeComponent();

        AdapterList.ItemsSource = _adapters;
        LogList.ItemsSource = _log;

        TitleBar.MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == MouseButtonState.Pressed) DragMove();
        };
        BtnMin.Click += (_, _) => WindowState = WindowState.Minimized;
        BtnClose.Click += (_, _) => Close();

        BtnToggle.Click += BtnToggle_Click;
        BtnRecheck.Click += (_, _) => { Send("RECHECK"); AddLocalHint("Перепроверяю пути..."); };
        BtnRestoreInternet.Click += BtnRestoreInternet_Click;

        DnsBox.LostFocus += (_, _) => PushField("dns", DnsBox.Text.Trim());
        BackupBox.LostFocus += (_, _) => PushField("backup", BackupBox.Text.Trim());
        DnsBox.KeyDown += (_, e) => { if (e.Key == Key.Enter) Keyboard.ClearFocus(); };
        BackupBox.KeyDown += (_, e) => { if (e.Key == Key.Enter) Keyboard.ClearFocus(); };

        BtnKick.Click += BtnKick_Click;
        BtnKickCancel.Click += (_, _) => KickOverlay.Visibility = Visibility.Collapsed;
        BtnKickGo.Click += BtnKickGo_Click;

        SwAutorun.Click += (_, _) => Send($"SET autorun={(SwAutorun.IsChecked == true ? 1 : 0)}");
        SwSysProxy.Click += (_, _) => Send($"SET sysproxy={(SwSysProxy.IsChecked == true ? 1 : 0)}");
        SwVerbose.Click += (_, _) => Send($"SET verbose={(SwVerbose.IsChecked == true ? 1 : 0)}");

        SizeChanged += (_, _) => UpdateClip();
        Loaded += (_, _) =>
        {
            UpdateClip();
            SpawnSparkles(44);
        };
        Closed += (_, _) => { _timer.Stop(); _client.Dispose(); };

        _timer.Interval = TimeSpan.FromMilliseconds(700);
        _timer.Tick += (_, _) => Poll();
        _timer.Start();
        Poll();
    }

    private void UpdateClip()
    {
        if (Content is System.Windows.Controls.Border b && b.Child is Grid g)
            g.Clip = new RectangleGeometry(new Rect(0, 0, ActualWidth, ActualHeight), 20, 20);
    }

    // ------------------------------------------------------------------
    // sparkles
    // ------------------------------------------------------------------

    private void SpawnSparkles(int count)
    {
        var rnd = new Random(1337);

        for (int i = 0; i < count; i++)
        {
            double size = 1.2 + rnd.NextDouble() * 2.6;
            var dot = new Ellipse
            {
                Width = size,
                Height = size,
                Fill = new SolidColorBrush(Color.FromRgb(0xCB, 0xD5, 0xFF)),
                Opacity = 0.05 + rnd.NextDouble() * 0.35
            };

            double x = rnd.NextDouble() * Width;
            double y = rnd.NextDouble() * Height;
            Canvas.SetLeft(dot, x);
            Canvas.SetTop(dot, y);

            var move = new TranslateTransform();
            dot.RenderTransform = move;
            Sparkles.Children.Add(dot);

            double drift = 30 + rnd.NextDouble() * 90;
            double secs = 11 + rnd.NextDouble() * 17;

            var rise = new DoubleAnimation
            {
                From = 0,
                To = -drift,
                Duration = TimeSpan.FromSeconds(secs),
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever
            };
            var sway = new DoubleAnimation
            {
                From = -8 - rnd.NextDouble() * 14,
                To = 8 + rnd.NextDouble() * 14,
                Duration = TimeSpan.FromSeconds(secs * 0.7),
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever
            };
            var twinkle = new DoubleAnimation
            {
                From = dot.Opacity,
                To = Math.Min(0.85, dot.Opacity + 0.35),
                Duration = TimeSpan.FromSeconds(2 + rnd.NextDouble() * 4),
                AutoReverse = true,
                RepeatBehavior = RepeatBehavior.Forever
            };

            move.BeginAnimation(TranslateTransform.YProperty, rise);
            move.BeginAnimation(TranslateTransform.XProperty, sway);
            dot.BeginAnimation(OpacityProperty, twinkle);
        }
    }

    // ------------------------------------------------------------------
    // polling
    // ------------------------------------------------------------------

    private void Send(string cmd) => Task.Run(() => _client.Send(cmd));

    private void PushField(string key, string value)
    {
        if (!_settingsLoaded) return;
        Send($"SET {key}={value}");
    }

    private void BtnToggle_Click(object sender, RoutedEventArgs e)
    {
        Send(BtnToggle.Content as string == "Старт" ? "START" : "STOP");
    }

    private void BtnRestoreInternet_Click(object sender, RoutedEventArgs e)
    {
        AddLocalHint("Снимаю блокировку, возвращаю обычный интернет...");
        Send("STOP");
    }

    private void Adapter_Click(object sender, MouseButtonEventArgs e)
    {
        if (sender is not FrameworkElement fe) return;
        if (fe.DataContext is not AdapterVm vm) return;

        /* Rows that would guarantee a dead proxy are not selectable. One
           stray click used to pin the bare Ethernet and block everything,
           with nothing on screen explaining why. */
        if (!vm.Selectable)
        {
            AddLocalHint(vm.Hint);
            return;
        }

        _pinnedIface = vm.Key;
        Send($"SET iface={vm.Key}");
        _adapterSignature = "";      // force a redraw of the selection
        AddLocalHint(vm.Key.Length == 0
            ? "Адаптер: авто — демон выберет туннель сам."
            : $"Адаптер закреплён: {vm.Key}");
    }

    // ------------------------------------------------------------------
    // kicking other clients out
    // ------------------------------------------------------------------

    private readonly ObservableCollection<KickVm> _kickItems = new();

    private async void BtnKick_Click(object sender, RoutedEventArgs e)
    {
        BtnKick.IsEnabled = false;
        var json = await Task.Run(() => _client.SendJson("SCAN"));
        BtnKick.IsEnabled = true;

        if (json is null)
        {
            AddLocalHint("Демон не ответил на проверку.");
            return;
        }

        _kickItems.Clear();
        KickList.ItemsSource = _kickItems;

        bool proxyDead = json.Value.TryGetProperty("sysProxyDead", out var d) &&
                         d.GetInt32() != 0;
        int needAdmin = 0;

        if (json.Value.TryGetProperty("items", out var arr) &&
            arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var it in arr.EnumerateArray())
            {
                bool killable = it.TryGetProperty("killable", out var k) &&
                                k.GetInt32() != 0;
                if (!killable) needAdmin++;
                _kickItems.Add(new KickVm
                {
                    Name = it.GetProperty("name").GetString() ?? "",
                    Detail = $"pid {it.GetProperty("pid").GetInt64()}   ·   "
                           + (it.TryGetProperty("why", out var w) ? w.GetString() : ""),
                    Warn = killable ? "" : "НУЖЕН АДМИН"
                });
            }
        }

        if (_kickItems.Count == 0 && !proxyDead)
        {
            AddLocalHint("Чужих VPN-клиентов не найдено, системный прокси в порядке.");
            return;
        }

        var lines = new List<string>();
        if (_kickItems.Count > 0)
            lines.Add($"Найдено клиентов: {_kickItems.Count}. Они будут закрыты.");
        else
            lines.Add("Чужих клиентов не найдено.");
        if (proxyDead)
            lines.Add("Системный прокси указывает на порт, где никто не отвечает — "
                    + "он будет сброшен. Скорее всего именно из-за него нет интернета.");
        if (needAdmin > 0)
            lines.Add($"{needAdmin} из них запущены с правами выше твоих — их не закрыть, "
                    + "пока демон сам не запущен от администратора.");

        KickIntro.Text = string.Join("\n\n", lines);
        KickOverlay.Visibility = Visibility.Visible;
    }

    private async void BtnKickGo_Click(object sender, RoutedEventArgs e)
    {
        BtnKickGo.IsEnabled = false;
        var json = await Task.Run(() => _client.SendJson("KICK"));
        BtnKickGo.IsEnabled = true;
        KickOverlay.Visibility = Visibility.Collapsed;

        if (json is null) { AddLocalHint("Демон не ответил."); return; }

        int killed = json.Value.TryGetProperty("killed", out var k) ? k.GetInt32() : 0;
        AddLocalHint(killed > 0
            ? $"Закрыто клиентов: {killed}. Подробности выше в журнале."
            : "Ничего закрыть не удалось — подробности выше в журнале.");
        Send("RECHECK");
    }

    private void AddLocalHint(string text)
    {
        _log.Add(new LogVm
        {
            Time = DateTime.Now.ToString("HH:mm:ss"),
            Message = "[UI] " + text,
            Brush = new SolidColorBrush(CAccent)
        });
        ScrollLogToEnd();
    }

    private async void Poll()
    {
        if (_busy) return;
        _busy = true;
        _tick++;

        try
        {
            bool wantIfaces = (_tick % 5 == 1);
            bool wantSettings = !_settingsLoaded || (_tick % 12 == 0);

            var result = await Task.Run(() =>
            {
                var r = new PollResult();
                var st = _client.SendJson("STATE");
                if (st.HasValue && st.Value.TryGetProperty("ok", out _))
                    r.State = DaemonState.From(st.Value);

                if (r.State != null)
                {
                    var lg = _client.SendJson($"LOG {_logNext}");
                    if (lg.HasValue)
                    {
                        if (lg.Value.TryGetProperty("next", out var nx))
                            r.LogNext = nx.GetInt32();
                        if (lg.Value.TryGetProperty("lines", out var arr) &&
                            arr.ValueKind == JsonValueKind.Array)
                        {
                            r.Lines = new List<LogLine>();
                            foreach (var it in arr.EnumerateArray())
                            {
                                r.Lines.Add(new LogLine
                                {
                                    Index = it.GetProperty("i").GetInt32(),
                                    Time = it.GetProperty("t").GetString() ?? "",
                                    Message = it.GetProperty("m").GetString() ?? ""
                                });
                            }
                        }
                    }

                    if (wantIfaces)
                    {
                        var ifj = _client.SendJson("IFACES");
                        if (ifj.HasValue && ifj.Value.TryGetProperty("ifaces", out var ia) &&
                            ia.ValueKind == JsonValueKind.Array)
                        {
                            r.Ifaces = new List<IfaceInfo>();
                            foreach (var it in ia.EnumerateArray())
                                r.Ifaces.Add(IfaceInfo.From(it));
                        }
                    }

                    if (wantSettings)
                    {
                        var sj = _client.SendJson("SETTINGS");
                        if (sj.HasValue) r.Settings = DaemonSettings.From(sj.Value);
                    }
                }
                return r;
            });

            ApplyPoll(result);
        }
        catch { /* the daemon may vanish mid-poll; the next tick reconnects */ }
        finally { _busy = false; }
    }

    private sealed class PollResult
    {
        public DaemonState State;
        public List<IfaceInfo> Ifaces;
        public DaemonSettings Settings;
        public List<LogLine> Lines;
        public int LogNext = -1;
    }

    private void ApplyPoll(PollResult r)
    {
        if (r.State == null)
        {
            GoOffline();
            return;
        }

        LinkDot.Fill = new SolidColorBrush(CGood);
        LinkText.Text = "подключено к демону";
        BtnToggle.IsEnabled = true;
        BtnRecheck.IsEnabled = true;

        if (r.Settings != null) ApplySettings(r.Settings);
        if (r.Lines is { Count: > 0 }) AppendLog(r.Lines);
        if (r.LogNext >= 0) _logNext = r.LogNext;
        if (r.Ifaces != null) ApplyIfaces(r.Ifaces, r.State);

        if (r.State.Ver == _lastVer) return;
        _lastVer = r.State.Ver;
        ApplyState(r.State);
    }

    /// <summary>
    /// With the daemon gone we know nothing, so we must claim nothing.
    /// Leaving the last green exit address on screen would tell her she is
    /// protected at the exact moment she is not.
    /// </summary>
    private void GoOffline()
    {
        LinkDot.Fill = new SolidColorBrush(CBad);
        LinkText.Text = "демон не отвечает";

        StatusWord.Text = "НЕТ СВЯЗИ";
        StatusWord.Foreground = new SolidColorBrush(CBad);
        StatusSub.Text = "демон не запущен — защиты нет";
        PaintRing(CIdle);

        ExitIpText.Text = "—";
        ExitIpText.Foreground = new SolidColorBrush(CIdle);
        RealIpText.Text = "—";
        CountersText.Text = "";
        HintBox.Visibility = Visibility.Collapsed;
        PortHint.Text = "Связи с демоном нет, поэтому здесь нечего показывать. "
                      + "Запусти vpn_proxy_daemon.exe.";

        BtnToggle.IsEnabled = false;
        BtnRecheck.IsEnabled = false;
        BtnRestoreInternet.Visibility = Visibility.Collapsed;

        if (_adapters.Count > 0) _adapters.Clear();
        _adapterSignature = "";
        _lastVer = -1;
    }

    private void ApplyState(DaemonState s)
    {
        Color c;
        string word, sub;

        if (!s.Running)
        {
            c = CIdle;
            word = "ОСТАНОВЛЕН";
            sub = "защита выключена";
        }
        else switch (s.Kind)
        {
            case 1:
                c = CGood;
                word = "ЗАЩИЩЕНО";
                sub = s.Iface;
                break;
            case 2:
                c = CWarn;
                word = "РЕЗЕРВ";
                sub = "туннель упал, идём через запасной путь";
                break;
            default:
                c = CBad;
                word = "БЛОКИРУЮ";
                sub = "наружу ничего не уходит";
                break;
        }

        ShowHint(s);

        StatusWord.Text = word;
        StatusWord.Foreground = new SolidColorBrush(c);
        StatusSub.Text = sub;
        PaintRing(c);

        ExitIpText.Text = string.IsNullOrEmpty(s.ExitIp) ? "—" : s.ExitIp;
        ExitIpText.Foreground = new SolidColorBrush(s.Running && s.Kind != 0 ? c : CIdle);
        RealIpText.Text = string.IsNullOrEmpty(s.RealIp) ? "—" : s.RealIp;

        BtnToggle.Content = s.Running ? "Стоп" : "Старт";
        BtnRestoreInternet.Visibility = s.Running ? Visibility.Visible : Visibility.Collapsed;
        CountersText.Text = s.Running
            ? $"пропущено {s.Served} · заблокировано {s.Blocked}"
            : "";

        _listening = s.Listening;
        _port = s.Port;
        UpdatePortHint();
    }

    private void UpdatePortHint()
    {
        if (!_listening)
        {
            PortHint.Text = "Слушатель не поднят — порт занят? "
                          + "Демон повторяет попытку каждые 3 секунды.";
            return;
        }

        PortHint.Text = _sysProxyOn
            ? $"SOCKS5 слушает 127.0.0.1:{_port}. Системный прокси включён: через демон "
              + "идёт всё, что уважает системные настройки. Прежнее значение сохранено "
              + "и вернётся при остановке."
            : $"SOCKS5 слушает 127.0.0.1:{_port} — только программы на этом ПК, которые "
              + "сами смотрят в прокси. Системный прокси не тронут, остальная машина "
              + "работает как обычно.";
    }

    /// <summary>
    /// When the switch is blocking, say plainly that nothing is leaking and
    /// what to press. A red screen with the real IP on it reads as "you are
    /// exposed" when the opposite is true.
    /// </summary>
    private void ShowHint(DaemonState s)
    {
        if (!s.Running || s.Kind != 0)
        {
            HintBox.Visibility = Visibility.Collapsed;
            return;
        }

        HintText.Text = _pinnedIface.Length > 0
            ? $"Закреплён «{_pinnedIface}», а он не прячет адрес. Наружу сейчас "
              + "ничего не уходит. Нажми «Авто» в списке адаптеров."
            : "Живого туннеля нет. Наружу ничего не уходит — включи VPN, и "
              + "защита поднимется сама.";
        HintBox.Visibility = Visibility.Visible;
    }

    private void PaintRing(Color c)
    {
        Ring.Stroke = new SolidColorBrush(c);
        RingGlow.Color = c;
        HaloStop.Color = Color.FromArgb(0x55, c.R, c.G, c.B);
        ScanArc.Opacity = 0.85;
    }

    private void ApplySettings(DaemonSettings s)
    {
        if (!DnsBox.IsKeyboardFocused) DnsBox.Text = s.Dns;
        if (!BackupBox.IsKeyboardFocused) BackupBox.Text = s.Backup;
        SwAutorun.IsChecked = s.Autorun;
        SwSysProxy.IsChecked = s.SysProxy;
        SwVerbose.IsChecked = s.Verbose;
        _pinnedIface = s.Iface ?? "";
        _sysProxyOn = s.SysProxy;
        _settingsLoaded = true;
        UpdatePortHint();
    }

    private void ApplyIfaces(List<IfaceInfo> list, DaemonState st)
    {
        var sb = new StringBuilder();
        sb.Append(_pinnedIface).Append('|');
        foreach (var a in list)
            sb.Append(a.Name).Append(a.Ip).Append(a.ExitIp)
              .Append(a.Up ? 1 : 0).Append(a.Reachable ? 1 : 0)
              .Append(a.Active ? 1 : 0).Append(';');

        string sig = sb.ToString();
        if (sig == _adapterSignature) return;
        _adapterSignature = sig;

        _adapters.Clear();
        _adapters.Add(AdapterVm.Auto(_pinnedIface.Length == 0));

        foreach (var a in list)
            _adapters.Add(AdapterVm.From(a, st.RealIp,
                          string.Equals(a.Name, _pinnedIface, StringComparison.Ordinal)));
    }

    private void AppendLog(List<LogLine> lines)
    {
        foreach (var l in lines)
        {
            _log.Add(new LogVm
            {
                Time = l.Time,
                Message = l.Message,
                Brush = new SolidColorBrush(ColourForLog(l.Message))
            });
        }
        while (_log.Count > 300) _log.RemoveAt(0);
        ScrollLogToEnd();
    }

    private void ScrollLogToEnd()
    {
        Dispatcher.BeginInvoke(new Action(() => LogScroll.ScrollToEnd()),
                               DispatcherPriority.Background);
    }

    private static Color ColourForLog(string m)
    {
        if (m.StartsWith("[KILL]") || m.StartsWith("[ERROR]")) return CBad;
        if (m.StartsWith("[EGRESS]")) return CGood;
        if (m.StartsWith("[UI]")) return CAccent;
        if (m.StartsWith("[SYSTEM]")) return Color.FromRgb(0x8A, 0x97, 0xAD);
        return Color.FromRgb(0x5C, 0x68, 0x80);
    }
}

// ----------------------------------------------------------------------

public sealed class AdapterVm
{
    public string Key { get; set; } = "";
    public string Name => Key;
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Badge { get; set; } = "";
    public string Hint { get; set; } = "";
    public bool Selectable { get; set; }
    public Cursor RowCursor => Selectable ? Cursors.Hand : Cursors.Arrow;
    public double RowOpacity => Selectable ? 1.0 : 0.62;
    public Brush BadgeFill { get; set; }
    public Brush BadgeText { get; set; }
    public Brush DotBrush { get; set; }
    public Brush RowFill { get; set; }
    public Brush RowStroke { get; set; }

    private static Brush Rgb(byte r, byte g, byte b) =>
        new SolidColorBrush(Color.FromRgb(r, g, b));
    private static Brush Argb(byte a, byte r, byte g, byte b) =>
        new SolidColorBrush(Color.FromArgb(a, r, g, b));

    private void Select(bool selected)
    {
        RowFill = selected ? Argb(0x22, 0x8B, 0x5C, 0xF6) : Argb(0x0E, 0xFF, 0xFF, 0xFF);
        RowStroke = selected ? Argb(0x88, 0x8B, 0x5C, 0xF6) : Argb(0x18, 0xFF, 0xFF, 0xFF);
    }

    public static AdapterVm Auto(bool selected)
    {
        var vm = new AdapterVm
        {
            Key = "",
            Title = "Авто",
            Detail = "первый живой туннель, кто бы его ни поднял",
            Badge = "АВТО",
            Selectable = true,
            Hint = "Демон сам возьмёт живой туннель. Обычно нужно именно это.",
            BadgeFill = Argb(0x33, 0x8B, 0x5C, 0xF6),
            BadgeText = Rgb(0xC4, 0xB5, 0xFD),
            DotBrush = Rgb(0x8B, 0x5C, 0xF6)
        };
        vm.Select(selected);
        return vm;
    }

    public static AdapterVm From(IfaceInfo a, string realIp, bool selected)
    {
        var vm = new AdapterVm
        {
            Key = a.Name,
            Title = a.Name,
            Detail = string.IsNullOrEmpty(a.ExitIp)
                ? (string.IsNullOrEmpty(a.Ip) ? "без адреса" : a.Ip)
                : $"{a.Ip}  →  {a.ExitIp}"
        };

        bool naked = !a.Tunnel && !string.IsNullOrEmpty(a.ExitIp) &&
                     a.ExitIp == realIp;
        bool proven = !string.IsNullOrEmpty(a.ExitIp) &&
                      !string.IsNullOrEmpty(realIp) && a.ExitIp != realIp;

        /* A tunnel can always be pinned, including a dead one - "block
           until this particular VPN is back" is a legitimate thing to want.
           Anything else has to have proved it changes the exit address. */
        vm.Selectable = a.Tunnel || proven;

        if (a.Tunnel)
            vm.Hint = "Закрепить этот туннель. Если он пропадёт, демон будет "
                    + "блокировать, а не искать замену.";
        else if (naked)
            vm.Hint = "Через него снаружи виден твой настоящий адрес. Выбрать "
                    + "нельзя — это была бы гарантированная утечка.";
        else if (proven)
            vm.Hint = "Проверен: внешний адрес через него отличается от "
                    + "настоящего, выбрать можно.";
        else if (!a.Up)
            vm.Hint = "Адаптер выключен.";
        else if (!a.Reachable)
            vm.Hint = "Адаптер никуда не ведёт.";
        else
            vm.Hint = "Ещё не проверен. Станет доступен, если проба покажет, "
                    + "что он прячет адрес.";

        if (a.Active)
        {
            vm.Badge = "АКТИВЕН";
            vm.BadgeFill = Argb(0x33, 0x34, 0xD3, 0x99);
            vm.BadgeText = Rgb(0x6E, 0xE7, 0xB7);
            vm.DotBrush = Rgb(0x34, 0xD3, 0x99);
        }
        else if (naked)
        {
            vm.Badge = "ГОЛЫЙ";
            vm.BadgeFill = Argb(0x33, 0xF8, 0x71, 0x71);
            vm.BadgeText = Rgb(0xFC, 0xA5, 0xA5);
            vm.DotBrush = Rgb(0xF8, 0x71, 0x71);
        }
        else if (a.Tunnel && a.Up)
        {
            vm.Badge = "ТУННЕЛЬ";
            vm.BadgeFill = Argb(0x33, 0x8B, 0x5C, 0xF6);
            vm.BadgeText = Rgb(0xC4, 0xB5, 0xFD);
            vm.DotBrush = Rgb(0x8B, 0x5C, 0xF6);
        }
        else if (!a.Up)
        {
            vm.Badge = "ВЫКЛ";
            vm.BadgeFill = Argb(0x18, 0xFF, 0xFF, 0xFF);
            vm.BadgeText = Rgb(0x7A, 0x87, 0x9C);
            vm.DotBrush = Rgb(0x4A, 0x54, 0x66);
        }
        else if (!a.Reachable)
        {
            vm.Badge = "НЕТ СЕТИ";
            vm.BadgeFill = Argb(0x18, 0xFF, 0xFF, 0xFF);
            vm.BadgeText = Rgb(0x7A, 0x87, 0x9C);
            vm.DotBrush = Rgb(0x4A, 0x54, 0x66);
        }
        else
        {
            vm.Badge = "ЖИВОЙ";
            vm.BadgeFill = Argb(0x18, 0xFF, 0xFF, 0xFF);
            vm.BadgeText = Rgb(0x8A, 0x97, 0xAD);
            vm.DotBrush = Rgb(0x8A, 0x97, 0xAD);
        }

        vm.Select(selected);
        return vm;
    }
}

public sealed class LogVm
{
    public string Time { get; set; } = "";
    public string Message { get; set; } = "";
    public Brush Brush { get; set; }
}

public sealed class KickVm
{
    public string Name { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Warn { get; set; } = "";
}
