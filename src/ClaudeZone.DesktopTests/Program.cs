using System.Collections.ObjectModel;
using System.IO;
using System.Security.Cryptography;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ClaudeZone.App;
using ClaudeZone.Core.Media;

static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
var folder = Directory.CreateTempSubdirectory("CZ-wic-");
try
{
    if (args.Length == 2)
    {
        var original = Hash(args[1]);
        var before = VideoPrivacyCleaner.Scan(args[1],args[0]);
        if (!before.ProbeSucceeded || before.ContainerTags.GetValueOrDefault("title") != "fixture-title") throw new Exception(before.Advisory);
        var clean = VideoPrivacyCleaner.CleanToNewCopy(args[1], folder.FullName, args[0]);
        if (!clean.Success || Hash(args[1]) != original) throw new Exception(clean.Summary);
        var after = VideoPrivacyCleaner.Scan(clean.OutputCopyPath!,args[0]);
        if (!after.ProbeSucceeded || after.ContainerTags.ContainsKey("title") || after.PrimaryVideoStreamCount != 1 || after.AudioStreamCount != 1) throw new Exception("video rescan mismatch");
        Console.WriteLine("[PASS] MP4 title removed, source intact, A/V preserved");
    }
    var icc = Path.Combine(Environment.SystemDirectory, @"spool\drivers\color\sRGB Color Space Profile.icm");
    var pixels = Enumerable.Range(0, 96 * 64 * 3).Select(i => (byte)(i * 13 + i / 12)).ToArray();
    var bitmap = BitmapSource.Create(96, 64, 96, 96, PixelFormats.Bgr24, null, pixels, 96 * 3);
    foreach (int count in new[] { 1, 2 })
    {
        var path = Path.Combine(folder.FullName, $"test-{count}.tif");
        var enc = new TiffBitmapEncoder();
        var metadata = new BitmapMetadata("tiff");
        metadata.SetQuery("/ifd/{ushort=315}", "synthetic author");
        for (int i = 0; i < count; i++) enc.Frames.Add(BitmapFrame.Create(bitmap,null,metadata,null));
        using (var f = File.Create(path)) enc.Save(f);
        var original = Hash(path);
        var result = WicEvidence.ExportPng(path,folder.FullName,default);
        if (Hash(path) != original || result.Success != (count == 1) ||
            (count == 1 && (WicEvidence.Verify(path) != WicEvidence.Verify(result.OutputCopyPath!) ||
            System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(result.OutputCopyPath!)).Contains("synthetic author"))))
            throw new Exception(result.Summary);
        Console.WriteLine($"[PASS] TIFF frames={count}: {result.Summary}");
    }
    foreach (var ext in new[] { "jpg", "png" })
    {
        string path = Path.Combine(folder.FullName, "fixture." + ext);
        var metadata = new BitmapMetadata(ext);
        if (ext == "jpg") metadata.SetQuery("/app1/ifd/{ushort=274}", (ushort)6);
        else metadata.SetQuery("/tEXt/{str=Comment}", "synthetic");
        var profile = new ColorContext(new Uri(icc));
        var frame = BitmapFrame.Create(bitmap, null, metadata, new ReadOnlyCollection<ColorContext>([profile]));
        BitmapEncoder encoder = ext == "jpg" ? new JpegBitmapEncoder() : new PngBitmapEncoder();
        encoder.Frames.Add(frame);
        using (var stream = File.Create(path)) encoder.Save(stream);
        var original = Hash(path);
        var source = WicEvidence.Verify(path);
        if (!source.CanDecode || source.IccSha256 != Hash(icc)) throw new Exception($"{ext} profile {source}");
        foreach (var preserve in ext == "jpg" ? new[] { true, false } : [true])
        {
            var result = ImagePrivacyCleaner.CleanToNewCopy(path, folder.FullName,
                new ImageCleanOptions(PreserveOrientationTag: preserve), WicEvidence.Verify);
            if (!result.Success || original != Hash(path)) throw new Exception(result.Summary);
            var copy = WicEvidence.Verify(result.OutputCopyPath!);
            if (source != copy || ImagePrivacyCleaner.Scan(result.OutputCopyPath!).OrientationValue !=
                (ext == "jpg" && preserve ? 6 : 1)) throw new Exception($"WIC mismatch {copy}");
            Console.WriteLine($"[PASS] {ext} preserve={preserve} {result.Summary}");
        }
        int calls = 0;
        var bad = ImagePrivacyCleaner.CleanToNewCopy(path, folder.FullName, ImageCleanOptions.Default,
            p => ++calls == 1 ? source : source with { PixelSha256 = "DIFFERENT" });
        if (bad.Success || bad.OutputCopyPath != null && File.Exists(bad.OutputCopyPath)) throw new Exception("pixel mismatch accepted");
        Console.WriteLine($"[PASS] {ext} changed pixel digest rejected");
    }
}
finally { folder.Delete(true); }
