using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace VpnKillUI;

/// <summary>
/// Talks to the daemon over its control pipe. The connection is opened
/// lazily and re-opened on failure, because the daemon is allowed to be
/// restarted underneath us and the window should simply reconnect.
/// </summary>
public sealed class DaemonClient : IDisposable
{
    private const string PipeName = "vpnkill.v1";

    private readonly object _gate = new();
    private NamedPipeClientStream _pipe;
    private StreamReader _reader;
    private StreamWriter _writer;

    public bool IsConnected
    {
        get { lock (_gate) return _pipe is { IsConnected: true }; }
    }

    private void Close()
    {
        try { _reader?.Dispose(); } catch { }
        try { _writer?.Dispose(); } catch { }
        try { _pipe?.Dispose(); } catch { }
        _reader = null;
        _writer = null;
        _pipe = null;
    }

    private bool EnsureOpen()
    {
        if (_pipe is { IsConnected: true }) return true;
        Close();

        try
        {
            var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut);
            pipe.Connect(700);

            var enc = new UTF8Encoding(false);
            _pipe = pipe;
            _writer = new StreamWriter(pipe, enc) { AutoFlush = true, NewLine = "\n" };
            _reader = new StreamReader(pipe, enc);
            return true;
        }
        catch
        {
            Close();
            return false;
        }
    }

    /// <summary>Sends one command, returns the raw JSON line or null.</summary>
    public string Send(string command)
    {
        lock (_gate)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (!EnsureOpen()) return null;
                try
                {
                    _writer.WriteLine(command);
                    var line = _reader.ReadLine();
                    if (line != null) return line;
                }
                catch { }
                Close();   // stale connection: retry once on a fresh one
            }
            return null;
        }
    }

    public JsonElement? SendJson(string command)
    {
        var raw = Send(command);
        if (string.IsNullOrEmpty(raw)) return null;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            return doc.RootElement.Clone();
        }
        catch { return null; }
    }

    public void Dispose()
    {
        lock (_gate) Close();
    }
}

public sealed class DaemonState
{
    public bool Running;
    public bool Listening;
    public int Port;
    public int Kind;               // 0 blocked, 1 tunnel, 2 backup
    public string Iface = "";
    public string BindIp = "";
    public string ExitIp = "";
    public string RealIp = "";
    public bool Verified;
    public long Served;
    public long Blocked;
    public long Ver = -1;

    public static DaemonState From(JsonElement e)
    {
        var s = new DaemonState();
        if (e.TryGetProperty("running", out var v)) s.Running = v.GetInt32() != 0;
        if (e.TryGetProperty("listening", out v)) s.Listening = v.GetInt32() != 0;
        if (e.TryGetProperty("port", out v)) s.Port = v.GetInt32();
        if (e.TryGetProperty("kind", out v)) s.Kind = v.GetInt32();
        if (e.TryGetProperty("iface", out v)) s.Iface = v.GetString() ?? "";
        if (e.TryGetProperty("bindIp", out v)) s.BindIp = v.GetString() ?? "";
        if (e.TryGetProperty("exitIp", out v)) s.ExitIp = v.GetString() ?? "";
        if (e.TryGetProperty("realIp", out v)) s.RealIp = v.GetString() ?? "";
        if (e.TryGetProperty("verified", out v)) s.Verified = v.GetInt32() != 0;
        if (e.TryGetProperty("served", out v)) s.Served = v.GetInt64();
        if (e.TryGetProperty("blocked", out v)) s.Blocked = v.GetInt64();
        if (e.TryGetProperty("ver", out v)) s.Ver = v.GetInt64();
        return s;
    }
}

public sealed class IfaceInfo
{
    public string Name = "";
    public string Ip = "";
    public string ExitIp = "";
    public bool Tunnel;
    public bool Up;
    public bool Gateway;
    public bool Reachable;
    public bool Active;

    public static IfaceInfo From(JsonElement e)
    {
        var a = new IfaceInfo();
        if (e.TryGetProperty("name", out var v)) a.Name = v.GetString() ?? "";
        if (e.TryGetProperty("ip", out v)) a.Ip = v.GetString() ?? "";
        if (e.TryGetProperty("exitIp", out v)) a.ExitIp = v.GetString() ?? "";
        if (e.TryGetProperty("tunnel", out v)) a.Tunnel = v.GetInt32() != 0;
        if (e.TryGetProperty("up", out v)) a.Up = v.GetInt32() != 0;
        if (e.TryGetProperty("gw", out v)) a.Gateway = v.GetInt32() != 0;
        if (e.TryGetProperty("reach", out v)) a.Reachable = v.GetInt32() != 0;
        if (e.TryGetProperty("active", out v)) a.Active = v.GetInt32() != 0;
        return a;
    }
}

public sealed class DaemonSettings
{
    public string Iface = "";
    public string Dns = "";
    public string Backup = "";
    public int Port;
    public bool SysProxy;
    public bool Verbose;
    public bool AutoStartProxy;
    public bool Autorun;

    public static DaemonSettings From(JsonElement e)
    {
        var s = new DaemonSettings();
        if (e.TryGetProperty("iface", out var v)) s.Iface = v.GetString() ?? "";
        if (e.TryGetProperty("dns", out v)) s.Dns = v.GetString() ?? "";
        if (e.TryGetProperty("backup", out v)) s.Backup = v.GetString() ?? "";
        if (e.TryGetProperty("port", out v)) s.Port = v.GetInt32();
        if (e.TryGetProperty("sysProxy", out v)) s.SysProxy = v.GetInt32() != 0;
        if (e.TryGetProperty("verbose", out v)) s.Verbose = v.GetInt32() != 0;
        if (e.TryGetProperty("autoStartProxy", out v)) s.AutoStartProxy = v.GetInt32() != 0;
        if (e.TryGetProperty("autorun", out v)) s.Autorun = v.GetInt32() != 0;
        return s;
    }
}

public sealed class LogLine
{
    public int Index;
    public string Time = "";
    public string Message = "";
}
