using System.Windows;
using System.Windows.Interop;

namespace ClaudeZone.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.FirstOrDefault() != "--configure")
        {
            new MainWindow().Show();
            return;
        }

        // An elevated replacement must never appear on its own after cancellation or timeout.
        if (e.Args is not ["--configure", var sid, _, _, _, _, _, var ticket, var bounds] ||
            !ClaudeZone.App.MainWindow.IsSetupOwner(sid) || !Guid.TryParseExact(ticket, "N", out var id))
        {
            Shutdown(8);
            return;
        }
        try
        {
            using var transfer = SetupHandoff.Open(id);
            var window = new MainWindow();
            window.RestorePlacement(bounds);
            new WindowInteropHelper(window).EnsureHandle();
            if (!transfer.TakeOver(window.Show)) Shutdown(12);
        }
        catch (Exception) { Shutdown(11); }
    }
}
