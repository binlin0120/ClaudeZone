using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using System.Windows;

namespace ClaudeZone.App;

// Session-local, one-use rendezvous. No deployment data or credentials travel through it.
internal sealed class SetupHandoff : IDisposable
{
    internal Guid Id { get; }
    private readonly EventWaitHandle _ready, _permit, _shown;

    internal SetupHandoff() : this(Guid.NewGuid(), true) { }
    internal static SetupHandoff Open(Guid id) => new(id, false);
    private SetupHandoff(Guid id, bool create)
    {
        Id = id;
        EventWaitHandle Signal(string suffix)
        {
            var name = $@"Local\ClaudeZone.Setup.{id:N}.{suffix}";
            return create ? new(false, EventResetMode.ManualReset, name) : EventWaitHandle.OpenExisting(name);
        }
        _ready = Signal("ready");
        _permit = Signal("permit");
        _shown = Signal("shown");
    }

    internal bool TakeOver(Action show)
    {
        _ready.Set();
        if (!_permit.WaitOne(TimeSpan.FromSeconds(8))) return false;
        show();
        if (!_permit.WaitOne(0)) return false;
        _shown.Set();
        return true;
    }

    internal async Task<bool> TransferAsync(Task launcherExit, Action hide, Action restore, TimeSpan timeout)
    {
        var elapsed = Stopwatch.StartNew();
        async Task<bool> WaitAsync(EventWaitHandle signal, bool untilLaunch)
        {
            while (!signal.WaitOne(0))
            {
                if ((untilLaunch && launcherExit.IsCompleted) || elapsed.Elapsed >= timeout) return signal.WaitOne(0);
                await Task.Delay(30);
            }
            return true;
        }
        if (!await WaitAsync(_ready, true)) return false;
        hide();
        _permit.Set();
        // The launcher may observe the HWND a moment before Show() returns.
        if (await WaitAsync(_shown, false)) return true;
        _permit.Reset();
        if (_shown.WaitOne(0)) return true;
        restore();
        return false;
    }

    public void Dispose()
    {
        _shown.Dispose();
        _permit.Dispose();
        _ready.Dispose();
    }
}

public partial class MainWindow
{
    internal static bool IsSetupOwner(string sid)
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value == sid && Elevated();
    }

    private string Placement()
    {
        var r = RestoreBounds;
        return FormattableString.Invariant($"{r.X},{r.Y},{r.Width},{r.Height},{WindowState == WindowState.Maximized}");
    }

    internal void RestorePlacement(string placement)
    {
        if (placement.Split(',') is not [var x, var y, var w, var h, var maximized]) return;
        static bool Number(string value, out double n) => double.TryParse(value, CultureInfo.InvariantCulture, out n) && double.IsFinite(n);
        if (!Number(x, out var left) || !Number(y, out var top) || !Number(w, out var width) || !Number(h, out var height) ||
            width < MinWidth || height < MinHeight || width > SystemParameters.VirtualScreenWidth * 2 || height > SystemParameters.VirtualScreenHeight * 2 ||
            left + width < SystemParameters.VirtualScreenLeft + 64 || left > SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth - 64 ||
            top < SystemParameters.VirtualScreenTop - 32 || top > SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight - 32) return;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = left; Top = top; Width = width; Height = height;
        if (maximized == "True") WindowState = WindowState.Maximized;
    }
}
