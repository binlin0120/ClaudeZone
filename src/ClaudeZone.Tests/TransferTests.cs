using System.Net;
using System.Security.Cryptography;
using ClaudeZone.Core;
namespace ClaudeZone.Tests;

internal static class TransferTests
{
    private enum Scenario { Parallel, Full, Unsatisfiable, WrongRange, WrongHash, Truncated, Busy, Limited, Cancel, Pause, Exhausted }
    private sealed class Fixture(byte[] data, Scenario mode) : HttpMessageHandler
    {
        public int Requests, Active, Peak;
        public bool Resumed;
        private readonly TaskCompletionSource all = new(TaskCreationOptions.RunContinuationsAsynchronously);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            var number = Interlocked.Increment(ref Requests);
            if (mode==Scenario.Full || (mode==Scenario.Unsatisfiable && request.Headers.Range==null))
                return new(HttpStatusCode.OK){Content=new ByteArrayContent(data)};
            if (mode==Scenario.Unsatisfiable) return new(HttpStatusCode.RequestedRangeNotSatisfiable);
            var r=request.Headers.Range!.Ranges.Single();
            int start=(int)r.From!.Value,end=(int)r.To!.Value;
            if (mode==Scenario.Exhausted || (number==1 && mode is Scenario.Busy or Scenario.Limited))
            {
                var throttle = new HttpResponseMessage(mode==Scenario.Busy ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.TooManyRequests);
                throttle.Headers.RetryAfter=new System.Net.Http.Headers.RetryConditionHeaderValue(mode==Scenario.Exhausted ? TimeSpan.FromHours(1) : TimeSpan.FromSeconds(1));
                return throttle;
            }
            if (mode==Scenario.Parallel && start!=0)
            {
                var current=Interlocked.Increment(ref Active);
                lock(all) Peak=Math.Max(Peak,current);
                if(current==16) all.TrySetResult();
                await all.Task.WaitAsync(TimeSpan.FromSeconds(5),ct);
                await Task.Delay(250,ct);
                Interlocked.Decrement(ref Active);
            }
            if (mode==Scenario.Truncated && start==1234) Resumed=true;
            var length=end-start+1;
            var body=new ByteArrayContent(data,start,mode==Scenario.Truncated && number==1 ? 1234 : length);
            body.Headers.ContentLength=length;
            body.Headers.ContentRange=new System.Net.Http.Headers.ContentRangeHeaderValue(start,mode==Scenario.WrongRange && start>0 ? end-1 : end,data.Length);
            return new(HttpStatusCode.PartialContent){Content=body};
        }
    }
    private sealed class Probe : IProgress<TransferStatus>
    {
        public long Bytes;
        public int Peak, MinLimit=16, FinalLimit;
        public TaskCompletionSource Paused = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Report(TransferStatus p)
        {
            if (p.Bytes<Bytes || p.Bytes>p.Total || p.Workers>16) throw new Exception("invalid progress");
            Bytes=p.Bytes;
            Peak=Math.Max(Peak,p.Workers);
            MinLimit=Math.Min(MinLimit,p.Limit);
            FinalLimit=p.Limit;
            if(p.Paused) Paused.TrySetResult();
        }
    }
    public static void Run()=>Cases().GetAwaiter().GetResult();
    static async Task Cases()
    {
        var data=new byte[8388641]; new Random(17).NextBytes(data);
        var hash=SHA256.HashData(data);
        var digest=Convert.ToHexString(hash);
        var source=new LanguageSource("ja-JP",26300,"https://download.microsoft.com/Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~ja-JP~.cab",data.Length,digest);
        if(!source.Valid("ja-JP",26300)||source.Valid("ja-JP",26100)||(source with{Url="https://download.microsoft.com.other.test/"}).Valid("ja-JP",26300)) throw new Exception("source binding");
        using var head=new HttpResponseMessage(HttpStatusCode.OK);
        head.Content.Headers.ContentLength=data.Length;
        if(LanguageDiscovery.FromMetadata(head,source.Url,"ja-JP",26300)!=null) throw new Exception("missing digest");
        head.Headers.TryAddWithoutValidation("Repr-Digest","sha-256=:"+Convert.ToBase64String(hash)+":");
        if(LanguageDiscovery.FromMetadata(head,source.Url,"ja-JP",26300)!=source || LanguageDiscovery.Matches(source.Url,"ko-KR") ||
           LanguageDiscovery.Matches(source.Url.Replace("amd64","arm64"),"ja-JP")) throw new Exception("metadata binding");
        var dir=Directory.CreateTempSubdirectory("cz-transfer-");
        try
        {
            foreach(var mode in Enum.GetValues<Scenario>())
            {
                var fixture=new Fixture(data,mode); using var client=new HttpClient(fixture);
                var path=Path.Combine(dir.FullName,"fixture.cab");
                using var cancel=new CancellationTokenSource(TimeSpan.FromSeconds(12));
                var probe=new Probe(); var control=new DownloadControl();
                bool pause=mode is Scenario.Pause or Scenario.Cancel;
                if(pause) control.Toggle();
                try
                {
                    var fetch=SegmentedDownload.FetchAsync(client,new Uri(source.Url),path,data.Length,mode==Scenario.WrongHash ? new string('0',64) : digest,probe,cancel.Token,control);
                    if(pause)
                    {
                        await probe.Paused.Task.WaitAsync(TimeSpan.FromSeconds(3));
                        if(fixture.Requests!=0 || fetch.IsCompleted) throw new Exception("pause ignored");
                        if(mode==Scenario.Cancel) cancel.Cancel(); else control.Toggle();
                    }
                    await fetch;
                    if(mode is Scenario.Cancel or Scenario.WrongRange or Scenario.WrongHash or Scenario.Exhausted || probe.Bytes!=data.Length || !File.ReadAllBytes(path).SequenceEqual(data)) throw new Exception("incorrect transfer "+mode);
                    if(mode==Scenario.Parallel && (fixture.Peak!=16 || probe.Peak!=16)) throw new Exception($"worker count {fixture.Peak}/{probe.Peak}");
                    if(mode==Scenario.Full && fixture.Requests!=1 || mode==Scenario.Unsatisfiable && fixture.Requests!=2 || mode==Scenario.Truncated && !fixture.Resumed) throw new Exception("invalid recovery "+mode);
                    if(mode is Scenario.Busy or Scenario.Limited && (probe.MinLimit!=8 || probe.FinalLimit!=16)) throw new Exception("throttle ignored");
                    File.Delete(path);
                }
                catch(InvalidDataException) when(mode is Scenario.WrongRange or Scenario.WrongHash or Scenario.Exhausted) { }
                catch(OperationCanceledException) when(mode==Scenario.Cancel && cancel.IsCancellationRequested) { }
                if(dir.EnumerateFiles().Any()) throw new Exception("part not deleted");
            }
        }
        finally {dir.Delete(true);}
    }
}
