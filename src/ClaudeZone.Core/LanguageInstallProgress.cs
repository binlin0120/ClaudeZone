using System.Text.RegularExpressions;

namespace ClaudeZone.Core;

public readonly record struct LanguageProgressView(string Detail, int? Percent);

// CBS progress records do not carry an ID. Accept only a new, unambiguous language
// operation followed by its own UUP start. Never treat a download as MUI readiness.
public sealed class LanguageInstallProgress(string language)
{
    private enum Stage { Waiting, Preparing, Download, Install, Next, Verify }
    private Stage stage;
    private string? session;
    private bool display, ambiguous;
    private int? download, job;
    private TimeSpan changed;
    private static readonly Regex Start = new(@"Exec: Processing started\.\s+Client: (?:Language Overlay Service|LanguageFeaturesOnDemand|LanguageResourceClientId|UpdateAgentLCU), Session: (\d+_\d+), Package: ([^, ]+)", RegexOptions.CultureInvariant);
    private static readonly Regex Progress = new(@"FCAcquirerWUClient: WULib DownloadProgress: \[(\d{1,3}) / 100\]", RegexOptions.CultureInvariant);

    public void ReportJob(int value, TimeSpan now)
    {
        if (value is < 0 or > 100 || value == job) return;
        job = value;
        changed = now;
    }

    internal void LoseCorrelation(bool reset = false)
    {
        ambiguous = !reset;
        session = null;
        download = null;
        stage = Stage.Waiting;
    }

    internal void ReadLine(string line, TimeSpan now)
    {
        if (ambiguous) return;
        if (line.Contains("Exec: Processing started.", StringComparison.Ordinal))
        {
            if (session != null) { LoseCorrelation(); return; }
            var match = Start.Match(line);
            if (!match.Success) { LoseCorrelation(); return; }
            var package = match.Groups[2].Value;
            display = package.StartsWith("Microsoft-Windows-Client-LanguagePack-Package~", StringComparison.OrdinalIgnoreCase) &&
                      package.Contains($"~{language}~", StringComparison.OrdinalIgnoreCase);
            if (!display && !(package.StartsWith("Microsoft-Windows-LanguageFeatures-", StringComparison.OrdinalIgnoreCase) &&
                package.Contains($"-{language}-Package~", StringComparison.OrdinalIgnoreCase))) { LoseCorrelation(); return; }
            session = match.Groups[1].Value;
            stage = display && line.Contains("Client: UpdateAgentLCU,", StringComparison.Ordinal) ? Stage.Install : Stage.Preparing;
            download = null;
            changed = now;
            return;
        }
        if (session == null)
        {
            if (line.Contains("FCAcquirerWUClient: Calling WindowsUpdateDownloadFromUUP", StringComparison.Ordinal) ||
                line.Contains("WULib DownloadProgress:", StringComparison.Ordinal)) LoseCorrelation();
            return;
        }
        if (line.Contains("FCAcquirerWUClient: Calling WindowsUpdateDownloadFromUUP", StringComparison.Ordinal))
        {
            if (stage != Stage.Preparing) { LoseCorrelation(); return; }
            stage = Stage.Download;
            changed = now;
        }
        else if (stage == Stage.Download && line.Contains("WULib DownloadProgress:", StringComparison.Ordinal))
        {
            var match = Progress.Match(line);
            if (match.Success && int.TryParse(match.Groups[1].Value, out int n) && n <= 100 && n != download)
            {
                download = n;
                changed = now;
            }
        }
        else if (line.Contains($"Session: {session} finalized.", StringComparison.Ordinal) ||
                 (line.Contains("Exec: Processing complete.", StringComparison.Ordinal) && line.Contains($"Session: {session},", StringComparison.Ordinal)))
        {
            session = null;
            stage = display ? Stage.Verify : Stage.Next;
            download = null;
            changed = now;
        }
        else if (stage == Stage.Download && download == 100 && line.Contains("FCAcquirerWUClient: WULib Mode Complete: [2]", StringComparison.Ordinal))
        {
            stage = Stage.Install;
            download = null;
            changed = now;
        }
    }

    public LanguageProgressView View(TimeSpan now)
    {
        var part = display ? "显示语言包" : "语言组件";
        var status = job == 100 ? "等待 Windows 确认安装结果" : job.HasValue ? $"Windows 更新 · 任务进度 {job}%" : stage switch
        {
            Stage.Preparing => $"正在准备{part}",
            Stage.Download when download == 100 => $"{part}已下载，等待 Windows 安装",
            Stage.Download when download.HasValue => $"正在下载{part} · {download}%",
            Stage.Download => $"正在下载{part}，等待进度",
            Stage.Install => $"Windows 正在安装{part}",
            Stage.Next => "正在等待 Windows 处理显示语言包",
            Stage.Verify => "正在核对显示语言包",
            _ => "等待 Windows 更新返回进度"
        };
        var idle = now - changed;
        if (idle >= TimeSpan.FromMinutes(3)) status += $" · {(int)idle.TotalMinutes} 分钟未更新，系统仍在处理";
        return new(status, job == 100 ? null : job ?? (download == 100 ? null : download));
    }
}

// Read only appended records, never scan the existing machine-wide history.
public sealed class LanguageLogTail
{
    private readonly string path;
    private DateTime created;
    private long offset;
    private string fragment = "";
    private bool stopped;

    public LanguageLogTail() : this(Path.Combine(System.Environment.GetFolderPath(
        System.Environment.SpecialFolder.Windows), "Logs", "CBS", "CBS.log")) { }

    internal LanguageLogTail(string file)
    {
        path = file;
        try
        {
            var info = new FileInfo(file);
            offset = info.Length;
            created = info.CreationTimeUtc;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { stopped = true; }
    }

    public void Poll(LanguageInstallProgress progress, TimeSpan now)
    {
        if (stopped) return;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var length = stream.Length;
            var stamp = File.GetCreationTimeUtc(stream.SafeFileHandle);
            if (stamp != created || length < offset || length - offset > (32 << 20))
            {
                created = stamp;
                offset = length;
                fragment = "";
                progress.LoseCorrelation(reset: true);
                return;
            }
            stream.Position = offset;
            if (length == offset) return;
            var buffer = new byte[65536];
            while (offset < length)
            {
                int count = stream.Read(buffer, 0, (int)Math.Min(length - offset, buffer.Length));
                if (count == 0) throw new EndOfStreamException();
                offset += count;
                var chunk = fragment + System.Text.Encoding.ASCII.GetString(buffer, 0, count);
                int pos = 0, end;
                while ((end = chunk.IndexOf('\n', pos)) >= 0)
                {
                    var line = chunk.AsSpan(pos, end - pos);
                    if (line.Contains("Exec: Processing", StringComparison.Ordinal) ||
                        line.Contains("FCAcquirerWUClient:", StringComparison.Ordinal) ||
                        line.Contains(" finalized.", StringComparison.Ordinal)) progress.ReadLine(line.ToString(), now);
                    pos = end + 1;
                }
                fragment = chunk[pos..];
                if (fragment.Length > 65536) throw new IOException();
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            stopped = true;
            progress.LoseCorrelation();
        }
    }
}
