using ClaudeZone.Core;

namespace ClaudeZone.Tests;

internal static class LanguageProgressTests
{
    internal static void Run()
    {
        static void Check(bool ok, string reason) { if (!ok) throw new Exception(reason); }
        const string start = "Exec: Processing started.  Client: Language Overlay Service, Session: 12_34, Package: Microsoft-Windows-LanguageFeatures-Basic-en-us-Package~31bf3856ad364e35~amd64~~10.0";
        const string begin = "FCAcquirerWUClient: Calling WindowsUpdateDownloadFromUUP";
        const string pct = "FCAcquirerWUClient: WULib DownloadProgress: [43 / 100]";
        const string display = "Exec: Processing started.  Client: UpdateAgentLCU, Session: 12_35, Package: Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~en-US~10.0";
        var now = TimeSpan.Zero;
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, [start, begin, pct]);
            var tail = new LanguageLogTail(path);
            var p = new LanguageInstallProgress("en-US");
            tail.Poll(p, now);
            Check(p.View(now).Percent == null, "old log reused");
            File.AppendAllLines(path, [start, begin]);
            File.AppendAllText(path, pct[..^4]);
            tail.Poll(p, now);
            Check(p.View(now).Percent == null, "partial progress");
            File.AppendAllText(path, pct[^4..] + "\n");
            tail.Poll(p, now);
            Check(p.View(now).Percent == 43, "segmented record");
            now += TimeSpan.FromMinutes(3);
            p.ReadLine(pct, now);
            Check(p.View(now).Detail.Contains("3 分钟未更新"), "duplicate reset stall");
            p.ReadLine(pct.Replace("43", "75"), now);
            Check(!p.View(now).Detail.Contains("未更新") && p.View(now).Percent == 75, "resume");
            p.ReadLine(pct.Replace("43", "100"), now);
            Check(p.View(now).Percent == null && p.View(now).Detail.Contains("等待"), "premature completion");
            p.ReadLine("Exec: Processing complete.  Session: 12_34, Package: Basic", now);
            Check(p.View(now).Detail.Contains("等待 Windows 处理显示语言包"), "stage transition");
            File.WriteAllText(path, "rotated\n");
            tail.Poll(p, now);
            File.AppendAllLines(path, [display]);
            tail.Poll(p, now);
            Check(p.View(now).Detail.Contains("安装显示语言包"), "LCU after rotation");
            p.ReportJob(61, now);
            Check(p.View(now).Percent == 61, "job precedence");
        }
        finally { File.Delete(path); }
        foreach (var locale in new[] { "ja-JP", "zh-TW", "de-DE" })
        {
            var p = new LanguageInstallProgress(locale);
            foreach (var line in new[] { start, begin, pct }) p.ReadLine(line, now);
            Check(p.View(now).Percent == null, "foreign language");
            p = new LanguageInstallProgress(locale);
            foreach (var line in new[] { start.Replace("en-us",locale), begin, pct }) p.ReadLine(line, now);
            Check(p.View(now).Percent == 43, locale);
            p.ReadLine(display, now);
            p.ReadLine(pct, now);
            Check(p.View(now).Percent == null, "overlapping session");
        }
    }
}
