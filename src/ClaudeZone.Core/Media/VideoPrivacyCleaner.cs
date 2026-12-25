using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ClaudeZone.Core.Media;

public sealed record VideoStreamInfo(
    int Index,
    string CodecType,
    string CodecName,
    string? CodecTagString,
    bool IsPrivateDataTrack,
    bool IsAttachedPic = false,
    Dictionary<string, string>? StreamTags = null);

public sealed record FfmpegToolchainInfo(
    string? FfmpegPath,
    string? FfprobePath,
    bool IsLgplCompliantBuild,
    bool BothToolsDynamicallyLinked,
    string? FfmpegSha256,
    string? FfprobeSha256,
    string? LicenseFilePath,
    string LicenseNote);

public sealed record VideoScanReport(
    bool ToolAvailable,
    bool IsLgplCompliantBuild,
    string FilePath,
    string FormatName,
    double DurationSeconds,
    Dictionary<string, string> ContainerTags,
    VideoStreamInfo[] Streams,
    int PrivateDataTrackCount,
    string Advisory,
    bool ProbeSucceeded = true,
    int AttachedPicCount = 0,
    int NonBenignContainerTagCount = 0,
    int NonBenignStreamTagCount = 0,
    int PrimaryVideoStreamCount = 0,
    int AudioStreamCount = 0);

public sealed record VideoCleanReport(
    bool Success,
    string SourceFilePath,
    string? OutputCopyPath,
    int RemovedContainerTagCount,
    int StrippedPrivateTrackCount,
    int RemainingTagCountAfterRescan,
    bool OriginalUntouched,
    string Summary,
    string HonestLimitationsNote,
    int StrippedAttachedPicCount = 0);

/// <summary>
/// Lossless video metadata, attached cover-art, and private-data-track stripper powered by
/// LGPL dynamically-linked FFmpeg/FFprobe (V1.1 Ch.15 &amp; R09).
/// Rectified for CZ-33 &amp; CZ-34:
/// - Uses -map 0:V (uppercase V) to exclude attached_pic cover art while preserving primary video/audio/subtitle streams.
/// - Verifies BOTH ffmpeg.exe and ffprobe.exe for LGPL dynamic linking (--enable-shared, no --enable-gpl/--enable-nonfree; fail-closed).
/// - Refuses GPL/NonFree/static builds by default in production.
/// - Explicit UTF-8 stdout/stderr (fixes GBK/CP936 Chinese paths), InvariantCulture duration parsing, true async timeout + Kill(entireProcessTree: true).
/// - Strict post-clean verification: ffprobe exit 0, attached_pic=0, private tracks=0, non-benign tags=0, primary video/audio counts preserved, duration delta &lt;= 0.5s; deletes failed outputs!
/// </summary>
public static class VideoPrivacyCleaner
{
    public const string HonestVideoLimitation =
        "诚实边界：1) 无损封装（-c copy）不会重编码视频码流，H.264/HEVC 码流内部可能存在的 SEI 私有单元标为「未核实」；2) 字幕文本内容与画面中的人脸、地标、水印、人声需人工复核。";

    private static readonly HashSet<string> PrivateTrackTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmcd", "gpmd", "fdsc", "meta", "mebx", "camm", "rtmd"
    };

    private static readonly HashSet<string> BenignContainerTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "major_brand", "minor_version", "compatible_brands", "encoder"
    };

    private static readonly HashSet<string> BenignStreamTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "language", "handler_name", "vendor_id", "encoder", "bps", "bps-eng", "duration", "duration-eng",
        "number_of_frames", "number_of_frames-eng", "number_of_bytes", "number_of_bytes-eng",
        "_statistics_writing_app", "_statistics_writing_date_utc", "_statistics_tags"
    };

    public static FfmpegToolchainInfo InspectFfmpegToolchain(string? customBinDir = null)
    {
        string? Find(string exe)
        {
            var directory = string.IsNullOrWhiteSpace(customBinDir)
                ? Path.Combine(AppContext.BaseDirectory, "tools", "ffmpeg") : Path.GetFullPath(customBinDir);
            var path = Path.Combine(directory, exe);
            return File.Exists(path) ? path : null;
        }

        var ffmpeg = Find("ffmpeg.exe");
        var ffprobe = Find("ffprobe.exe");
        if (ffmpeg is null || ffprobe is null)
        {
            return new FfmpegToolchainInfo(ffmpeg, ffprobe, false, false, null, null, null,
                "未检测到完整的 LGPL 动态链接版 ffmpeg.exe 与 ffprobe.exe（请放入受保护目录 tools\\ffmpeg，并在发布包附带 LGPL 许可文本）。");
        }

        var ffmpegCheck = VerifySingleBinaryLgplShared(ffmpeg);
        var ffprobeCheck = VerifySingleBinaryLgplShared(ffprobe);
        var bothLgpl = ffmpegCheck.IsLgpl && ffprobeCheck.IsLgpl;
        var bothShared = ffmpegCheck.IsShared && ffprobeCheck.IsShared;
        var compliant = bothLgpl && bothShared;

        var binDir = Path.GetDirectoryName(ffmpeg) ?? "";
        var licensePath = new[] { "LICENSE", "LICENSE.txt", "COPYING.LGPLv2.1", "COPYING.LGPLv3" }
            .Select(n => Path.Combine(binDir, n))
            .FirstOrDefault(File.Exists);

        string note;
        if (!ffmpegCheck.RanOk || !ffprobeCheck.RanOk)
        {
            note = $"FFmpeg/FFprobe 版本探测失败，按安全默认拒绝使用（ffmpeg: {ffmpegCheck.Detail}; ffprobe: {ffprobeCheck.Detail}）。";
        }
        else if (!bothLgpl)
        {
            note = "拒绝使用：检测到 GPL 或 NonFree 构建（--enable-gpl / --enable-nonfree），不符合商业分发 LGPL 合规要求。";
        }
        else if (!bothShared)
        {
            note = "拒绝使用：检测到静态链接构建（缺少 --enable-shared），商业分发须使用 LGPL 动态链接构建以便替换动态库。";
        }
        else
        {
            note = licensePath is not null
                ? $"已核验 LGPL 动态链接版 FFmpeg/FFprobe（含许可文件 {Path.GetFileName(licensePath)}）。"
                : "已核验 LGPL 动态链接版 FFmpeg/FFprobe（提示：同目录未见 LICENSE/COPYING.LGPL 文本，正式分发时需随包附带）。";
        }

        return new FfmpegToolchainInfo(
            ffmpeg,
            ffprobe,
            IsLgplCompliantBuild: compliant,
            BothToolsDynamicallyLinked: bothShared,
            FfmpegSha256: ComputeFileSha256(ffmpeg),
            FfprobeSha256: ComputeFileSha256(ffprobe),
            LicenseFilePath: licensePath,
            LicenseNote: note);
    }

    /// <summary>
    /// Backward-compatible tuple helper delegating to strict InspectFfmpegToolchain.
    /// </summary>
    public static (string? FfmpegPath, string? FfprobePath, bool IsLgplBuild, string LicenseNote) DetectFfmpegTools(string? customBinDir = null)
    {
        var info = InspectFfmpegToolchain(customBinDir);
        return (info.FfmpegPath, info.FfprobePath, info.IsLgplCompliantBuild, info.LicenseNote);
    }

    private static (bool RanOk, bool IsLgpl, bool IsShared, string Detail) VerifySingleBinaryLgplShared(string exePath)
    {
        try
        {
            var run = RunProcessSync(exePath, ["-version"], TimeSpan.FromSeconds(5), CancellationToken.None);
            if (!run.Completed || run.ExitCode != 0)
                return (false, false, false, $"退出码 {run.ExitCode}");

            return EvaluateVersionBannerCompliance(run.Stdout + "\n" + run.Stderr);
        }
        catch (Exception ex)
        {
            return (false, false, false, ex.Message);
        }
    }

    /// <summary>
    /// Pure deterministic compliance check over an ffmpeg/ffprobe -version banner (unit-testable).
    /// Fail-closed: requires explicit --enable-shared and absence of --enable-gpl / --enable-nonfree.
    /// </summary>
    public static (bool RanOk, bool IsLgpl, bool IsShared, string Detail) EvaluateVersionBannerCompliance(string versionBanner)
    {
        if (string.IsNullOrWhiteSpace(versionBanner) ||
            !versionBanner.Contains("configuration:", StringComparison.OrdinalIgnoreCase))
        {
            return (false, false, false, "缺少 configuration 构建配置行");
        }

        var hasGpl = versionBanner.Contains("--enable-gpl", StringComparison.OrdinalIgnoreCase);
        var hasNonFree = versionBanner.Contains("--enable-nonfree", StringComparison.OrdinalIgnoreCase);
        var hasShared = versionBanner.Contains("--enable-shared", StringComparison.OrdinalIgnoreCase);
        var isLgpl = !hasGpl && !hasNonFree;

        return (true, isLgpl, hasShared, $"lgpl={isLgpl}, shared={hasShared}");
    }

    public static VideoScanReport Scan(
        string videoPath,
        string? customBinDir = null,
        bool allowNonLgplForLocalTest = false,
        CancellationToken cancellationToken = default)
    {
        var full = Path.GetFullPath(videoPath);
        if (!File.Exists(full)) throw new FileNotFoundException($"找不到视频文件：{full}");

        var tc = InspectFfmpegToolchain(customBinDir);
        if (tc.FfprobePath is null || (!tc.IsLgplCompliantBuild && !allowNonLgplForLocalTest))
        {
            return new VideoScanReport(false, tc.IsLgplCompliantBuild, full, "", 0, new(), [], 0, tc.LicenseNote, ProbeSucceeded: false);
        }

        var run = RunProcessSync(
            tc.FfprobePath,
            ["-v", "error", "-print_format", "json", "-show_format", "-show_streams", full],
            TimeSpan.FromSeconds(15),
            cancellationToken);

        if (!run.Completed || run.ExitCode != 0)
        {
            return new VideoScanReport(true, tc.IsLgplCompliantBuild, full, "", 0, new(), [], 0,
                $"ffprobe 解析视频失败（退出码 {run.ExitCode}）：{run.Stderr.Trim()}", ProbeSucceeded: false);
        }

        return ParseFfprobeJson(full, run.Stdout, tc.IsLgplCompliantBuild, tc.LicenseNote);
    }

    public static VideoScanReport ParseFfprobeJson(string filePath, string ffprobeJson, bool isLgpl, string advisoryPrefix)
    {
        var tags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var streams = new List<VideoStreamInfo>();
        var formatName = "";
        double duration = 0;

        if (string.IsNullOrWhiteSpace(ffprobeJson))
        {
            return new VideoScanReport(true, isLgpl, filePath, "", 0, tags, [], 0,
                $"{advisoryPrefix} ffprobe 未返回有效 JSON。", ProbeSucceeded: false);
        }

        try
        {
            using var doc = JsonDocument.Parse(ffprobeJson);
            var hasFormat = doc.RootElement.TryGetProperty("format", out var fmt) && fmt.ValueKind == JsonValueKind.Object;
            var hasStreams = doc.RootElement.TryGetProperty("streams", out var stArr) && stArr.ValueKind == JsonValueKind.Array;
            if (!hasFormat && !hasStreams)
            {
                return new VideoScanReport(true, isLgpl, filePath, "", 0, tags, [], 0,
                    $"{advisoryPrefix} ffprobe JSON 缺少 format 与 streams 节点。", ProbeSucceeded: false);
            }

            if (hasFormat)
            {
                if (fmt.TryGetProperty("format_name", out var fn)) formatName = fn.GetString() ?? "";
                if (fmt.TryGetProperty("duration", out var dur) &&
                    double.TryParse(dur.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d))
                {
                    duration = d;
                }
                if (fmt.TryGetProperty("tags", out var t) && t.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in t.EnumerateObject())
                        tags[prop.Name] = prop.Value.GetString() ?? "";
                }
            }

            if (hasStreams)
            {
                foreach (var st in stArr.EnumerateArray())
                {
                    var idx = st.TryGetProperty("index", out var ix) ? ix.GetInt32() : 0;
                    var type = st.TryGetProperty("codec_type", out var ct) ? ct.GetString() ?? "" : "";
                    var codec = st.TryGetProperty("codec_name", out var cn) ? cn.GetString() ?? "" : "";
                    var tagStr = st.TryGetProperty("codec_tag_string", out var cts) ? cts.GetString() : null;

                    var isAttachedPic = false;
                    if (st.TryGetProperty("disposition", out var disp) && disp.ValueKind == JsonValueKind.Object &&
                        disp.TryGetProperty("attached_pic", out var ap) && ap.ValueKind == JsonValueKind.Number &&
                        ap.GetInt32() == 1)
                    {
                        isAttachedPic = true;
                    }

                    var sTags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    if (st.TryGetProperty("tags", out var stagsEl) && stagsEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in stagsEl.EnumerateObject())
                            sTags[prop.Name] = prop.Value.GetString() ?? "";
                    }

                    var isPrivate = type.Equals("data", StringComparison.OrdinalIgnoreCase) ||
                                    type.Equals("attachment", StringComparison.OrdinalIgnoreCase) ||
                                    (!string.IsNullOrEmpty(tagStr) && PrivateTrackTags.Contains(tagStr));

                    streams.Add(new VideoStreamInfo(idx, type, codec, tagStr, isPrivate, isAttachedPic, sTags));
                }
            }
        }
        catch (JsonException jex)
        {
            return new VideoScanReport(true, isLgpl, filePath, "", 0, tags, [], 0,
                $"{advisoryPrefix} ffprobe JSON 解析失败：{jex.Message}", ProbeSucceeded: false);
        }

        var privCount = streams.Count(s => s.IsPrivateDataTrack);
        var attachedPicCount = streams.Count(s => s.IsAttachedPic);
        var primaryVideoCount = streams.Count(s => s.CodecType.Equals("video", StringComparison.OrdinalIgnoreCase) && !s.IsAttachedPic);
        var audioCount = streams.Count(s => s.CodecType.Equals("audio", StringComparison.OrdinalIgnoreCase));
        var nonBenignContainerTags = tags.Keys.Count(k => !BenignContainerTags.Contains(k));
        var nonBenignStreamTags = streams.Sum(s => s.StreamTags is null ? 0 : s.StreamTags.Keys.Count(k => !BenignStreamTags.Contains(k)));

        var probeOk = !string.IsNullOrEmpty(formatName) && streams.Count > 0;
        return new VideoScanReport(
            ToolAvailable: true,
            IsLgplCompliantBuild: isLgpl,
            FilePath: filePath,
            FormatName: formatName,
            DurationSeconds: duration,
            ContainerTags: tags,
            Streams: [.. streams],
            PrivateDataTrackCount: privCount,
            Advisory: $"{advisoryPrefix} 发现容器标签 {tags.Count} 项（非结构性 {nonBenignContainerTags}）、流标签非结构性 {nonBenignStreamTags} 项、私有轨 {privCount} 条、附加封面流 {attachedPicCount} 条。",
            ProbeSucceeded: probeOk,
            AttachedPicCount: attachedPicCount,
            NonBenignContainerTagCount: nonBenignContainerTags,
            NonBenignStreamTagCount: nonBenignStreamTags,
            PrimaryVideoStreamCount: primaryVideoCount,
            AudioStreamCount: audioCount);
    }

    /// <summary>
    /// Builds FFmpeg lossless remux arguments.
    /// CRITICAL (CZ-33): uses uppercase -map 0:V (NOT 0:v) so attached_pic cover art is excluded!
    /// Also strips container (-map_metadata -1), per-stream (-map_metadata:s -1), and chapter (-map_chapters -1) metadata.
    /// </summary>
    public static string[] BuildLosslessStripArgumentList(string sourcePath, string outputCopyPath) =>
    [
        "-hide_banner", "-loglevel", "error", "-y",
        "-i", sourcePath,
        "-map", "0:V",
        "-map", "0:a?",
        "-map", "0:s?",
        "-map_metadata", "-1",
        "-map_metadata:s", "-1",
        "-map_chapters", "-1",
        "-c", "copy",
        outputCopyPath
    ];

    public static string BuildLosslessStripArguments(string sourcePath, string outputCopyPath) =>
        $"-hide_banner -loglevel error -y -i \"{sourcePath}\" -map 0:V -map 0:a? -map 0:s? -map_metadata -1 -map_metadata:s -1 -map_chapters -1 -c copy \"{outputCopyPath}\"";

    public static VideoCleanReport CleanToNewCopy(
        string sourceVideoPath,
        string outputDirectory,
        string? customBinDir = null,
        bool allowNonLgplForLocalTest = false,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var sourceFull = Path.GetFullPath(sourceVideoPath);
        var tc = InspectFfmpegToolchain(customBinDir);

        if (tc.FfmpegPath is null || tc.FfprobePath is null)
        {
            return new VideoCleanReport(false, sourceFull, null, 0, 0, 0,
                OriginalUntouched: true, tc.LicenseNote, HonestVideoLimitation);
        }
        if (!tc.IsLgplCompliantBuild && !allowNonLgplForLocalTest)
        {
            return new VideoCleanReport(false, sourceFull, null, 0, 0, 0,
                OriginalUntouched: true, $"合规拦截：{tc.LicenseNote}", HonestVideoLimitation);
        }

        var before = Scan(sourceFull, customBinDir, allowNonLgplForLocalTest, cancellationToken);
        if (!before.ToolAvailable || !before.ProbeSucceeded)
        {
            return new VideoCleanReport(false, sourceFull, null, 0, 0, before.ContainerTags.Count,
                OriginalUntouched: true, $"源视频探测失败，拒绝清理：{before.Advisory}", HonestVideoLimitation);
        }

        Directory.CreateDirectory(outputDirectory);
        var baseName = Path.GetFileNameWithoutExtension(sourceFull) + "_clean";
        var ext = Path.GetExtension(sourceFull);
        var outPath = ReserveNonCollidingPath(outputDirectory, baseName, ext, sourceFull);

        try
        {
            var args = BuildLosslessStripArgumentList(sourceFull, outPath);
            var run = RunProcessSync(tc.FfmpegPath, args, TimeSpan.FromMinutes(3), cancellationToken);
            if (!run.Completed || run.ExitCode != 0 || !File.Exists(outPath))
            {
                TryDeleteQuietly(outPath);
                var reason = run.TimedOut ? "FFmpeg 执行超时已强杀" : $"FFmpeg 无损封装失败（退出码 {run.ExitCode}）：{run.Stderr.Trim()}";
                return new VideoCleanReport(false, sourceFull, null, 0, 0, before.ContainerTags.Count,
                    OriginalUntouched: true, reason, HonestVideoLimitation);
            }

            var after = Scan(outPath, customBinDir, allowNonLgplForLocalTest, cancellationToken);
            var durationOk = before.DurationSeconds > 0 && after.DurationSeconds > 0 && Math.Abs(after.DurationSeconds - before.DurationSeconds) <= 0.5;
            static string[] Tracks(VideoScanReport report) => report.Streams
                .Where(x => !x.IsAttachedPic && x.CodecType is "video" or "audio" or "subtitle")
                .Select(x => x.CodecType + ":" + x.CodecName).Order().ToArray();
            var streamsPreserved = before.PrimaryVideoStreamCount > 0 && Tracks(before).SequenceEqual(Tracks(after));

            var ok = after.ProbeSucceeded &&
                     after.PrivateDataTrackCount == 0 &&
                     after.AttachedPicCount == 0 &&
                     after.NonBenignContainerTagCount == 0 &&
                     after.NonBenignStreamTagCount == 0 &&
                     streamsPreserved &&
                     durationOk;

            if (!ok)
            {
                TryDeleteQuietly(outPath);
                var fails = new List<string>();
                if (!after.ProbeSucceeded) fails.Add("复扫 ffprobe 失败");
                if (after.PrivateDataTrackCount > 0) fails.Add($"残留私有轨 {after.PrivateDataTrackCount}");
                if (after.AttachedPicCount > 0) fails.Add($"残留附加封面流 {after.AttachedPicCount}");
                if (after.NonBenignContainerTagCount > 0) fails.Add($"残留容器隐私标签 {after.NonBenignContainerTagCount}");
                if (after.NonBenignStreamTagCount > 0) fails.Add($"残留流隐私标签 {after.NonBenignStreamTagCount}");
                if (!streamsPreserved) fails.Add($"视频、音频或字幕轨数或编码不符（前 V={before.PrimaryVideoStreamCount}/A={before.AudioStreamCount}，后 V={after.PrimaryVideoStreamCount}/A={after.AudioStreamCount}）");
                if (!durationOk) fails.Add($"时长偏差超过 0.5s（前 {before.DurationSeconds:F2}s，后 {after.DurationSeconds:F2}s）");

                return new VideoCleanReport(false, sourceFull, null, 0, 0,
                    after.NonBenignContainerTagCount + after.NonBenignStreamTagCount,
                    OriginalUntouched: true,
                    $"清理复验未通过，已删除不合格副本（原件零改动）：{string.Join("；", fails)}",
                    HonestVideoLimitation);
            }

            return new VideoCleanReport(
                Success: true,
                SourceFilePath: sourceFull,
                OutputCopyPath: outPath,
                RemovedContainerTagCount: before.NonBenignContainerTagCount,
                StrippedPrivateTrackCount: before.PrivateDataTrackCount,
                RemainingTagCountAfterRescan: after.NonBenignContainerTagCount + after.NonBenignStreamTagCount,
                OriginalUntouched: true,
                Summary: $"已完成无损封装并通过独立 ffprobe 复验（剥离私有轨 {before.PrivateDataTrackCount} 条、封面流 {before.AttachedPicCount} 条，时长一致，原文件零改动）。",
                HonestLimitationsNote: HonestVideoLimitation,
                StrippedAttachedPicCount: before.AttachedPicCount);
        }
        catch
        {
            TryDeleteQuietly(outPath);
            throw;
        }
    }

    private sealed record ProcessRunResult(bool Completed, bool TimedOut, int ExitCode, string Stdout, string Stderr);

    private static ProcessRunResult RunProcessSync(string exePath, IEnumerable<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var a in arguments)
            psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"无法启动进程：{exePath}");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);

        try
        {
            proc.WaitForExitAsync(cts.Token).GetAwaiter().GetResult();
            var stdout = stdoutTask.GetAwaiter().GetResult();
            var stderr = stderrTask.GetAwaiter().GetResult();
            return new ProcessRunResult(true, false, proc.ExitCode, stdout, stderr);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            if (ct.IsCancellationRequested) throw;
            return new ProcessRunResult(false, true, -1, "", "Process timed out");
        }
    }

    private static string ReserveNonCollidingPath(string dir, string baseName, string ext, string sourceFull)
    {
        for (var idx = 0; idx < 10_000; idx++)
        {
            var candidate = idx == 0
                ? Path.Combine(dir, baseName + ext)
                : Path.Combine(dir, $"{baseName}_{idx}{ext}");
            var full = Path.GetFullPath(candidate);
            if (string.Equals(full, sourceFull, StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                using var fs = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                return full;
            }
            catch (IOException) when (File.Exists(full)) { }
        }
        throw new IOException("无法为视频清理副本分配不冲突文件名。");
    }

    private static string? ComputeFileSha256(string path)
    {
        try
        {
            using var fs = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        catch { return null; }
    }

    private static void TryDeleteQuietly(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}
