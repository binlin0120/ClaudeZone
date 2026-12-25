using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace ClaudeZone.App;

public partial class MainWindow
{
    private TaskCompletionSource<char[]?>? _passwordEntry;

    internal Task<char[]?> RequestPasswordAsync(string details)
    {
        if (_passwordEntry != null) throw new InvalidOperationException("请先完成当前设置。");
        _passwordEntry = new(TaskCreationOptions.RunContinuationsAsynchronously);
        SetupDetails.Text = details;
        SetupPasswordError.Text = "";
        SetupFields.Visibility = Visibility.Collapsed;
        SetupConfirm.Visibility = Visibility.Visible;
        Page1.ScrollToTop();
        SetupPassword.Focus();
        return _passwordEntry.Task;
    }

    private void FinishPasswordEntry(char[]? value)
    {
        var entry = _passwordEntry;
        if (entry == null) return;
        _passwordEntry = null;
        SetupPassword.Clear();
        SetupRepeat.Clear();
        SetupConfirm.Visibility = Visibility.Collapsed;
        SetupFields.Visibility = Visibility.Visible;
        entry.SetResult(value);
    }

    private void CancelPasswordEntry() => FinishPasswordEntry(null);
    private void CancelSetup_Click(object sender, RoutedEventArgs e) => CancelPasswordEntry();
    private void SetupConfirm_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        e.Handled = true;
        CancelPasswordEntry();
    }

    private static char[] ReadEntry(PasswordBox box)
    {
        using var secret = box.SecurePassword;
        var buffer = new char[secret.Length];
        var ptr = Marshal.SecureStringToBSTR(secret);
        try { Marshal.Copy(ptr, buffer, 0, buffer.Length); return buffer; }
        finally { Marshal.ZeroFreeBSTR(ptr); }
    }

    private void ConfirmSetup_Click(object sender, RoutedEventArgs e)
    {
        if (_passwordEntry == null) return;
        char[]? password = null, repeat = null;
        try
        {
            password = ReadEntry(SetupPassword);
            if (password.Length < 6 || password.Contains('\0'))
            {
                SetupPasswordError.Text = "请设置至少 6 个字符的密码。";
                SetupPassword.Focus();
                return;
            }
            repeat = ReadEntry(SetupRepeat);
            if (!password.AsSpan().SequenceEqual(repeat))
            {
                SetupPasswordError.Text = "两次输入的密码不一样，请再输入一次。";
                SetupRepeat.Clear();
                SetupRepeat.Focus();
                return;
            }
            FinishPasswordEntry(password);
            password = null; // The transaction clears its copy in finally.
        }
        finally
        {
            if (password != null) Array.Clear(password);
            if (repeat != null) Array.Clear(repeat);
        }
    }
}
