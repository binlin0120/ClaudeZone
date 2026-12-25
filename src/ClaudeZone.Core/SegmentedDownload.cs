using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace ClaudeZone.Core;

public record TransferStatus(long Bytes, long Total, int Workers, double BytesPerSecond,
    bool Checking = false, bool Paused = false, int Limit = 16, bool Retrying = false)
{
    public double Percent => 100.0 * Bytes / Total;
    public string Summary
    {
        get
        {
            if (Checking) return "下载完成 · 正在核对 SHA-256";
            var amount = $"{Percent:F1}%  ·  {Bytes/1048576d:F1} / {Total/1048576d:F1} MB";
            if (Paused) return amount + "  ·  已暂停";
            var eta = BytesPerSecond > 0 && Bytes < Total ? $"  ·  约剩 {Math.Ceiling((Total-Bytes)/BytesPerSecond):N0} 秒" : "";
            var speed = BytesPerSecond >= 1048576 ? $"{BytesPerSecond/1048576:F1} MB/s" : $"{BytesPerSecond/1024:F0} KB/s";
            return $"{amount}  ·  {speed}  ·  {Workers} 路下载" + (Retrying ? "  ·  等待重试" : eta);
        }
    }
}

public sealed class DownloadControl
{
    private readonly object sync = new();
    private TaskCompletionSource? resume;
    private readonly Stopwatch active = Stopwatch.StartNew();
    public bool Paused { get { lock (sync) return resume != null; } }
    internal double Seconds { get { lock (sync) return active.Elapsed.TotalSeconds; } }
    public void Toggle()
    {
        lock (sync)
        {
            if (resume == null)
            {
                active.Stop();
                resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            else
            {
                active.Start();
                resume.SetResult();
                resume = null;
            }
        }
    }
    internal Task WaitAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (sync) return resume?.Task.WaitAsync(ct) ?? Task.CompletedTask;
    }
}

public static class SegmentedDownload
{
    private const int MaxWorkers = 16;
    private sealed class Part(long start, long end)
    {
        public long End = end, Position = start;
        public int Failures;
    }
    private record Retry(Part Part, bool Throttled, TimeSpan Delay);

    public static Task<string> FetchAsync(HttpClient client, Uri source, string destination, long size, string digest,
        IProgress<TransferStatus>? progress, CancellationToken token, DownloadControl? control = null)
    {
        if (size is <=0 or > 2147483648 || digest.Length!=64 || !digest.All(Uri.IsHexDigit)) throw new InvalidDataException("缺少有效的文件大小或校验值。");
        return FetchCoreAsync(client,source,destination,size,digest,progress,token,control);
    }

    // The Claude endpoint publishes a signed MSIX, not a separate SHA-256 manifest.
    internal static Task<string> FetchDesktopAsync(HttpClient client, Uri source, string destination, long size,
        IProgress<TransferStatus>? progress, CancellationToken token)
    {
        if (!Apps.DesktopInstaller.IsRelease(source) || size is <= 0 or > 1073741824) throw new InvalidDataException("官网安装包信息有误。");
        return FetchCoreAsync(client,source,destination,size,null,progress,token,null);
    }

    private static async Task<string> FetchCoreAsync(HttpClient client, Uri source, string destination, long size, string? digest,
        IProgress<TransferStatus>? progress, CancellationToken token, DownloadControl? control)
    {
        if (File.Exists(destination)) throw new IOException("文件已存在。");
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var temp = destination+"."+Guid.NewGuid().ToString("N")+(digest == null ? ".part.msix" : ".part");
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var ct = stop.Token;
        control ??= new();
        // Aim for four batches on large files; avoid tiny HTTP requests and long tail segments.
        long chunk = Math.Clamp((size+63)/64, 256*1024, 4*1024*1024);
        int ceiling = (int)Math.Clamp(size/(256*1024), 1, MaxWorkers);
        int limit = ceiling, active = 0;
        bool ranged = ceiling > 1, probing = ranged;
        long received = 0;
        var pending = new Queue<Part>();
        var headers = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool headersProcessed = !ranged;
        pending.Enqueue(new(0, ranged ? chunk-1 : size-1));
        var running = new List<Task<Retry?>>();
        var clock = Stopwatch.StartNew();
        TimeSpan resumeAt = TimeSpan.Zero;
        double last = control.Seconds, speed = 0;
        long sampled = 0;
        void Report(bool checking = false)
        {
            var now = control.Seconds;
            var bytes = Interlocked.Read(ref received);
            if (now-last >= .2)
            {
                var rate = Math.Max(0,bytes-sampled)/(now-last);
                speed = rate == 0 || speed == 0 ? rate : .65*speed+.35*rate;
                last = now;
                sampled = bytes;
            }
            bool paused = control.Paused;
            progress?.Report(new(bytes,size,paused ? 0 : Volatile.Read(ref active),speed,checking,paused,limit,clock.Elapsed<resumeAt));
        }
        try
        {
            await using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.Asynchronous|FileOptions.RandomAccess))
            {
                async Task<Retry?> Download(Part part)
                {
                    await control.WaitAsync(ct).ConfigureAwait(false);
                    Interlocked.Increment(ref active);
                    try
                    {
                        using var request = new HttpRequestMessage(HttpMethod.Get,source);
                        if (ranged) request.Headers.Range = new RangeHeaderValue(part.Position,part.End);
                        using var response = await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
                        if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
                        {
                            var retry = response.Headers.RetryAfter;
                            return new(part,true,retry?.Delta ?? (retry?.Date-DateTimeOffset.UtcNow) ?? TimeSpan.Zero);
                        }
                        if (response.StatusCode == HttpStatusCode.RequestTimeout || (int)response.StatusCode>=500)
                            return new(part,false,TimeSpan.Zero);
                        if (probing && response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
                        {
                            probing = ranged = false;
                            ceiling = limit = 1;
                            part.End = size-1;
                            headers.SetResult(false);
                            return new(part,false,TimeSpan.Zero);
                        }
                        response.EnsureSuccessStatusCode();
                        if (probing && response.StatusCode == HttpStatusCode.OK)
                        {
                            ranged = false;
                            ceiling = limit = 1;
                            part.End = size-1;
                        }
                        var range = response.Content.Headers.ContentRange;
                        if ((ranged ? response.StatusCode != HttpStatusCode.PartialContent || range?.Unit!="bytes" ||
                            range.From!=part.Position || range.To!=part.End || range.Length!=size : response.StatusCode!=HttpStatusCode.OK) ||
                            response.Content.Headers.ContentLength is long count && count!=part.End-part.Position+1)
                            throw new InvalidDataException("分段范围或文件大小不符。");
                        if (probing)
                        {
                            probing = false;
                            headers.SetResult(ranged);
                        }
                        await using var input = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        var buffer = new byte[65536];
                        while (true)
                        {
                            await control.WaitAsync(ct).ConfigureAwait(false);
                            idle.CancelAfter(TimeSpan.FromSeconds(35));
                            int n = await input.ReadAsync(buffer,idle.Token).ConfigureAwait(false);
                            idle.CancelAfter(Timeout.Infinite);
                            if (n==0) break;
                            if (part.Position+n>part.End+1) throw new InvalidDataException("分段过长。");
                            await control.WaitAsync(ct).ConfigureAwait(false);
                            await RandomAccess.WriteAsync(file.SafeFileHandle,buffer.AsMemory(0,n),part.Position,ct).ConfigureAwait(false);
                            part.Position+=n;
                            Interlocked.Add(ref received,n);
                        }
                        if (part.Position!=part.End+1) return new(part,false,TimeSpan.Zero);
                        return null;
                    }
                    catch (HttpRequestException ex) when (ex.StatusCode == null) { return new(part,false,TimeSpan.Zero); }
                    catch (IOException) when (!ct.IsCancellationRequested) { return new(part,false,TimeSpan.Zero); }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new(part,false,TimeSpan.Zero); }
                    finally { Interlocked.Decrement(ref active); }
                }

                // One scheduler owns the concurrency budget. Existing requests drain on a throttle.
                int successes = 0;
                using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(200));
                var tick = timer.WaitForNextTickAsync(ct).AsTask();
                try
                {
                    while (pending.Count > 0 || running.Count > 0 || !headersProcessed && headers.Task.IsCompleted)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (control.Seconds > 1800) throw new OperationCanceledException("下载超时。");
                        if (!headersProcessed && headers.Task.IsCompleted)
                        {
                            headersProcessed = true;
                            if (await headers.Task.ConfigureAwait(false))
                                for (long start=chunk; start<size; start+=chunk)
                                    pending.Enqueue(new(start,Math.Min(size,start+chunk)-1));
                        }
                        foreach (var task in running.Where(x=>x.IsCompleted).ToArray())
                        {
                            running.Remove(task);
                            var retry = await task.ConfigureAwait(false);
                            if (retry == null)
                            {
                                if (limit < ceiling && clock.Elapsed >= resumeAt && ++successes >= limit)
                                {
                                    limit = Math.Min(ceiling,limit*2);
                                    successes = 0;
                                }
                                continue;
                            }
                            var part = retry.Part;
                            if (++part.Failures > 4 || retry.Delay > TimeSpan.FromMinutes(3))
                                throw new InvalidDataException("下载服务器暂时不可用，请稍后重试。");
                            if (ranged && part.Position > part.End) throw new InvalidDataException("无法确认分段结尾，请重试。");
                            if (!ranged)
                            {
                                Interlocked.Add(ref received,-part.Position);
                                part.Position = 0;
                            }
                            if (retry.Throttled)
                            {
                                if (clock.Elapsed >= resumeAt) limit = Math.Max(1,limit/2);
                                successes = 0;
                            }
                            var delay = TimeSpan.FromMilliseconds(300 << (part.Failures-1));
                            var next = clock.Elapsed + (retry.Delay > delay ? retry.Delay : delay);
                            if (next > resumeAt) resumeAt = next;
                            pending.Enqueue(part);
                        }
                        while (!control.Paused && clock.Elapsed >= resumeAt && running.Count < limit && pending.TryDequeue(out var part))
                            running.Add(Download(part));
                        if (!headersProcessed && headers.Task.IsCompleted) continue;
                        if (running.Count == 0 && pending.Count == 0) break;
                        if (tick.IsCompleted)
                        {
                            await tick.ConfigureAwait(false);
                            Report();
                            tick = timer.WaitForNextTickAsync(ct).AsTask();
                        }
                        var waits = running.Cast<Task>().Append(tick);
                        await Task.WhenAny(headersProcessed ? waits : waits.Append(headers.Task)).ConfigureAwait(false);
                    }
                }
                catch
                {
                    stop.Cancel();
                    try { await Task.WhenAll(running).ConfigureAwait(false); } catch { /* preserve the triggering failure */ }
                    throw;
                }
                await control.WaitAsync(ct).ConfigureAwait(false);
                Report(true);
                file.Position=0;
                if(file.Length!=size || (digest != null && !Convert.ToHexString(await SHA256.HashDataAsync(file,ct).ConfigureAwait(false))
                    .Equals(digest,StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidDataException("文件校验失败，已丢弃此次下载。");
            }
            ct.ThrowIfCancellationRequested();
            if (digest == null) Apps.DesktopInstaller.Verify(temp);
            if(OperatingSystem.IsWindows()) File.WriteAllText(temp+":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
            ct.ThrowIfCancellationRequested();
            File.Move(temp,destination);
            return destination;
        }
        finally { File.Delete(temp); }
    }
}

public sealed record LanguageSource(string Language,int Build,string Url,long Size,string Sha256)
{
    public bool Valid(string language,int build) => Language==language && Build==build && Size is >0 and <=1073741824 &&
        Sha256 is {Length:64} && Sha256.All(Uri.IsHexDigit) && Trusted(Url,out _);

    internal static bool Trusted(string url,out Uri? uri) => Uri.TryCreate(url,UriKind.Absolute,out uri) &&
        uri is {Scheme:"https",IsDefaultPort:true,UserInfo:"",Fragment:""} &&
        (uri.Host=="download.microsoft.com" || uri.Host.EndsWith(".download.windowsupdate.com",StringComparison.Ordinal) ||
          uri.Host.EndsWith(".delivery.mp.microsoft.com",StringComparison.Ordinal));
}
