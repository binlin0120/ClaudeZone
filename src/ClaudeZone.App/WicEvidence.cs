using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ClaudeZone.Core.Media;

namespace ClaudeZone.App;

internal static class WicEvidence
{
    // Optional, explicitly confirmed conversion. Never carry over source metadata or thumbnails.
    internal static ImageCleanReport ExportPng(string source, string directory, CancellationToken ct)
    {
        string? created = null;
        try
        {
            using var input = File.OpenRead(source);
            var scan = ImagePrivacyCleaner.Scan(source);
            if (scan.Format is not ("TIFF" or "HEIC")) throw new InvalidDataException("文件签名不匹配。");
            var decoder = BitmapDecoder.Create(input, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
            if (decoder.Frames.Count != 1) throw new InvalidDataException("仅支持单帧图像。");
            var frame = decoder.Frames[0];
            if (frame.Metadata is BitmapMetadata meta)
                foreach (var tag in new[] { "/ifd/{ushort=274}", "/app1/ifd/{ushort=274}", "/exif/ifd/{ushort=274}" })
                    if (meta.ContainsQuery(tag) && Convert.ToInt32(meta.GetQuery(tag)) != 1)
                        throw new InvalidDataException("方向非标准，请先手工核实旋转方向。");
            var before = Verify(source);
            if (!before.CanDecode) throw new InvalidDataException("无法核实源图像素。");
            ct.ThrowIfCancellationRequested();
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(new WriteableBitmap(frame), null, null, frame.ColorContexts));
            Directory.CreateDirectory(directory);
            var output = Path.Combine(directory, Path.GetFileNameWithoutExtension(source) + "_clean_" + Guid.NewGuid().ToString("N") + ".png");
            using (var stream = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = output;
                encoder.Save(stream);
            }
            ct.ThrowIfCancellationRequested();
            var after = ImagePrivacyCleaner.Scan(output);
            if (after.Format != "PNG" || !after.IsStructurallyValid || after.Findings.Any(x => x.IsPrivacySensitive) || Verify(output) != before)
                throw new InvalidDataException("PNG 副本的像素、ICC 或元数据未通过复核。");
            return new(true,source,output,"PNG",0,0,true,true,"已生成 PNG 副本并复核像素和 ICC。请手工核对显示方向。",ImagePrivacyCleaner.VisualDisclaimer,1,true);
        }
        catch (Exception ex)
        {
            if (created != null) File.Delete(created);
            if (ex is OperationCanceledException) throw;
            return new(false,source,null,"PNG",0,0,false,true,"未转换：" + ex.Message,ImagePrivacyCleaner.VisualDisclaimer);
        }
    }

    internal static ImageDecodeVerification Verify(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var decoder = BitmapDecoder.Create(fs, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
            var frame = decoder.Frames[0];
            var w = frame.PixelWidth;
            var h = frame.PixelHeight;
            if (w <= 0 || h <= 0)
                return new ImageDecodeVerification(false, 0, 0, "WIC 解码返回无效图像尺寸。");

            // One canonical pixel representation. Do not apply EXIF rotation or a display profile.
            var pixels = new FormatConvertedBitmap(frame, PixelFormats.Rgba64, null, 0);
            int stride = checked(w * 8);
            var row = new byte[stride];
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            for (int y = 0; y < h; y++)
            {
                pixels.CopyPixels(new Int32Rect(0, y, w, 1), row, stride, 0);
                digest.AppendData(row);
            }
            var profiles = new List<string>();
            if (frame.ColorContexts is { } contexts)
                foreach (var context in contexts)
                {
                    using var profile = context.OpenProfileStream();
                    profiles.Add(Convert.ToHexString(SHA256.HashData(profile)));
                }
            return new ImageDecodeVerification(true, w, h, PixelSha256: Convert.ToHexString(digest.GetHashAndReset()),
                IccSha256: profiles.Count > 0 ? string.Join(",", profiles) : null);
        }
        catch (Exception ex)
        {
            return new ImageDecodeVerification(false, 0, 0, ex.Message);
        }
    }

}
