using System.Buffers.Binary;
using System.Text;

namespace ClaudeZone.Core.Media;

public sealed record MetadataFinding(
    string Category,
    string TagOrChunk,
    string Preview,
    bool IsPrivacySensitive = true);

public sealed record ImageCleanOptions(
    bool StripExifPrivacyTags = true,
    bool PreserveOrientationTag = true,
    bool StripXmp = true,
    bool StripIptc = true,
    bool StripComments = true,
    bool StripPngTextTime = true)
{
    public static ImageCleanOptions Default { get; } = new();
}

public sealed record ImageFormatSupportEntry(
    string Format,
    bool SupportedForLosslessClean,
    string StatusLabel,
    string Detail);

public sealed record ImageDecodeVerification(
    bool CanDecode,
    int Width,
    int Height,
    string? ErrorMessage = null,
    string? PixelSha256 = null,
    string? IccSha256 = null);

public sealed record ImageScanReport(
    string FilePath,
    string Format,
    bool SupportedForLosslessClean,
    long FileSizeBytes,
    bool HasIccColorProfile,
    bool HasOrientationTag,
    MetadataFinding[] Findings,
    string Advisory,
    int OrientationValue = 1,
    bool IsStructurallyValid = true,
    int Width = 0,
    int Height = 0,
    string[]? UnverifiedAreas = null);

public sealed record ImageCleanReport(
    bool Success,
    string SourceFilePath,
    string? OutputCopyPath,
    string Format,
    int RemovedFindingCount,
    int RemainingFindingCountAfterRescan,
    bool PreservedIccProfile,
    bool OriginalUntouched,
    string Summary,
    string VisualPrivacyDisclaimer,
    int PreservedOrientationValue = 1,
    bool IndependentDecodeVerified = false);

/// <summary>
/// Zero-dependency, commercial-license-clean, lossless binary metadata scanner &amp; stripper (V1.1 Ch.15 &amp; R09).
/// Rectified for CZ-31, CZ-32, CZ-40:
/// - No extension fallback on invalid magic bytes; enforces strict container integrity (JPEG SOF/SOS/EOI, PNG IHDR/IDAT/IEND+CRC32, WebP RIFF/payload).
/// - Scans &amp; strips JPEG APP1/APP13/COM across ALL scans including post-SOS trailing markers (with FF00 stuffing &amp; RST skip).
/// - Real binary TIFF IFD parser for exact Orientation/GPS/Device/DateTime/Thumbnail tags (no naive "GPS" substring matching).
/// - Preserves Orientation 2..8 by emitting a minimal 26-byte Orientation-ONLY TIFF block (tag 0x0112 only, zero privacy data).
/// - Atomic exclusive FileMode.CreateNew output allocation + independent decoder verification hook + cleanup of failed copies + CancellationToken support.
/// </summary>
public static class ImagePrivacyCleaner
{
    public const string VisualDisclaimer = "边界提醒：元数据清理仅剥离文件内嵌信息（GPS/设备型号/拍摄时间/作者/编辑记录等），无法消除画面本身的人脸、地标、字幕、水印或可识别物体。";

    private static readonly byte[] PngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    public static readonly ImageFormatSupportEntry[] FormatSupportMatrix =
    [
        new("JPEG", true, "支持无损清理", "支持跨多扫描/SOS段后剥离 APP1(EXIF/XMP)、APP13(IPTC)、COM，保留 APP2 ICC 与可选方向标签 1-8。"),
        new("PNG", true, "支持无损清理", "支持严格 CRC-32 校验与块级剥离 eXIf/tEXt/zTXt/iTXt/tIME，保留 IHDR/IDAT/IEND 与 iCCP/sRGB。"),
        new("WebP", true, "支持无损清理", "支持 RIFF EXIF/XMP 清理、VP8X 标志位同步、ICCP 保留与可选最小方向 EXIF 保留。"),
        new("HEIC", false, "可尝试另存 PNG", "需系统可解码的单帧图像。转换后请核对方向；不支持 HEIC 原格式改写。"),
        new("TIFF", false, "可另存 PNG", "仅支持单页可验证图像；不支持 TIFF 原格式改写。")
    ];

    private static readonly uint[] Crc32Table = BuildCrc32Table();

    public static ImageScanReport Scan(string filePath)
    {
        var full = Path.GetFullPath(filePath);
        if (!File.Exists(full))
            throw new FileNotFoundException($"找不到图片文件：{full}");

        var data = File.ReadAllBytes(full);
        var fmt = DetectFormatByMagicOnly(data);

        return fmt switch
        {
            "JPEG" => ScanJpeg(full, data),
            "PNG" => ScanPng(full, data),
            "WebP" => ScanWebP(full, data),
            "HEIC" or "TIFF" => new ImageScanReport(
                full, fmt, SupportedForLosslessClean: false, data.Length, false, false, [],
                $"{fmt} 原格式元数据未核实。桌面端可在确认后尝试另存单帧 PNG。",
                OrientationValue: 1,
                IsStructurallyValid: true,
                UnverifiedAreas: [$"{fmt} 容器元数据未核实（当前范围未包含该格式无损改写）"]),
            _ => new ImageScanReport(
                full, "Unknown", SupportedForLosslessClean: false, data.Length, false, false, [],
                "文件签名无效、格式不受支持或文件已损坏（已拒绝按扩展名回退）。",
                OrientationValue: 1,
                IsStructurallyValid: false,
                UnverifiedAreas: ["文件头签名无效或已损坏"])
        };
    }

    public static ImageCleanReport CleanToNewCopy(
        string sourceFilePath,
        string outputDirectory,
        ImageCleanOptions? options = null,
        Func<string, ImageDecodeVerification>? independentDecoder = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        options ??= ImageCleanOptions.Default;

        var sourceFull = Path.GetFullPath(sourceFilePath);
        var before = Scan(sourceFull);
        if (!before.SupportedForLosslessClean || !before.IsStructurallyValid)
        {
            return new ImageCleanReport(false, sourceFull, null, before.Format, 0, before.Findings.Length,
                before.HasIccColorProfile, OriginalUntouched: true, before.Advisory, VisualDisclaimer,
                PreservedOrientationValue: before.OrientationValue, IndependentDecodeVerified: false);
        }

        // If caller provides an independent decoder (e.g. Windows WIC BitmapDecoder), validate source BEFORE cleaning
        ImageDecodeVerification? sourceDecoded = null;
        if (independentDecoder is not null)
        {
            sourceDecoded = independentDecoder(sourceFull);
            if (!sourceDecoded.CanDecode || sourceDecoded.Width <= 0 || sourceDecoded.Height <= 0)
            {
                return new ImageCleanReport(false, sourceFull, null, before.Format, 0, before.Findings.Length,
                    before.HasIccColorProfile, OriginalUntouched: true,
                    $"源图片独立解码校验失败（拒绝生成损坏副本）：{sourceDecoded.ErrorMessage ?? "无效图像数据"}",
                    VisualDisclaimer,
                    PreservedOrientationValue: before.OrientationValue,
                    IndependentDecodeVerified: false);
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        Directory.CreateDirectory(outputDirectory);

        var raw = File.ReadAllBytes(sourceFull);
        byte[] cleaned = before.Format switch
        {
            "JPEG" => StripJpeg(raw, before.OrientationValue, options, cancellationToken),
            "PNG" => StripPng(raw, before.OrientationValue, options, cancellationToken),
            "WebP" => StripWebP(raw, before.OrientationValue, options, cancellationToken),
            _ => throw new NotSupportedException(before.Format)
        };

        cancellationToken.ThrowIfCancellationRequested();

        var baseName = Path.GetFileNameWithoutExtension(sourceFull);
        var ext = Path.GetExtension(sourceFull);
        var outPath = WriteNewExclusiveCopy(outputDirectory, baseName + "_clean", ext, sourceFull, cleaned);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // 1. Structural & metadata re-scan
            var after = Scan(outPath);
            var remainingUnexpected = CountRemainingSelectedFindings(after.Findings, options);

            // 2. Optional independent decoder verification
            var decodeOk = true;
            string digestNote = "";
            string? decodeError = null;
            if (independentDecoder is not null)
            {
                var afterDecoded = independentDecoder(outPath);
                decodeOk = afterDecoded.CanDecode &&
                           afterDecoded.Width > 0 &&
                           afterDecoded.Height > 0 &&
                           (sourceDecoded is null ||
                            (afterDecoded.Width == sourceDecoded.Width && afterDecoded.Height == sourceDecoded.Height));
                if (sourceDecoded?.PixelSha256 != null)
                {
                    decodeOk &= sourceDecoded.PixelSha256 == afterDecoded.PixelSha256 &&
                        sourceDecoded.IccSha256 == afterDecoded.IccSha256 &&
                        (!before.HasIccColorProfile || !string.IsNullOrEmpty(sourceDecoded.IccSha256));
                    digestNote = $" 像素 SHA256={afterDecoded.PixelSha256} ICC SHA256={afterDecoded.IccSha256 ?? "无"}";
                }
                if (!decodeOk)
                {
                    decodeError = afterDecoded.ErrorMessage ??
                                  $"解码尺寸、像素或 ICC 内容未通过校验（源 {sourceDecoded?.Width}x{sourceDecoded?.Height}，后 {afterDecoded.Width}x{afterDecoded.Height}）";
                }
            }

            var orientationOk = !options.PreserveOrientationTag ||
                                before.OrientationValue <= 1 ||
                                after.OrientationValue == before.OrientationValue;

            var ok = after.SupportedForLosslessClean &&
                     after.IsStructurallyValid &&
                     remainingUnexpected == 0 &&
                     decodeOk &&
                     orientationOk;

            if (!ok)
            {
                TryDeleteFileQuietly(outPath);
                var reasons = new List<string>();
                if (!after.IsStructurallyValid) reasons.Add("结构复验失败");
                if (remainingUnexpected > 0) reasons.Add($"复扫仍残留 {remainingUnexpected} 项选定隐私元数据");
                if (!decodeOk) reasons.Add($"独立解码校验失败（{decodeError}）");
                if (!orientationOk) reasons.Add($"方向标签未保持（源 {before.OrientationValue}，后 {after.OrientationValue}）");

                return new ImageCleanReport(
                    Success: false,
                    SourceFilePath: sourceFull,
                    OutputCopyPath: null,
                    Format: before.Format,
                    RemovedFindingCount: 0,
                    RemainingFindingCountAfterRescan: remainingUnexpected,
                    PreservedIccProfile: false,
                    OriginalUntouched: true,
                    Summary: $"清理校验未通过，已自动删除不合格副本（原件零改动）：{string.Join("；", reasons)}",
                    VisualPrivacyDisclaimer: VisualDisclaimer,
                    PreservedOrientationValue: after.OrientationValue,
                    IndependentDecodeVerified: decodeOk);
            }

            var removed = Math.Max(0, before.Findings.Length - after.Findings.Length);
            var orientNote = options.PreserveOrientationTag && before.OrientationValue > 1
                ? $"，已保留最小方向标签 Orientation={after.OrientationValue}（不含 GPS/设备/时间）"
                : "";
            var summary = $"已完成 {before.Format} 无损清理并生成新副本（清除 {removed} 项隐私元数据，复扫选定残留 0 项{orientNote}，原件零改动）。";

            return new ImageCleanReport(
                Success: true,
                SourceFilePath: sourceFull,
                OutputCopyPath: outPath,
                Format: before.Format,
                RemovedFindingCount: removed,
                RemainingFindingCountAfterRescan: remainingUnexpected,
                PreservedIccProfile: after.HasIccColorProfile,
                OriginalUntouched: true,
                Summary: summary + digestNote,
                VisualPrivacyDisclaimer: VisualDisclaimer,
                PreservedOrientationValue: after.OrientationValue,
                IndependentDecodeVerified: independentDecoder is not null && decodeOk);
        }
        catch (OperationCanceledException)
        {
            TryDeleteFileQuietly(outPath);
            throw;
        }
        catch
        {
            TryDeleteFileQuietly(outPath);
            throw;
        }
    }

    private static int CountRemainingSelectedFindings(MetadataFinding[] findings, ImageCleanOptions opts)
    {
        var count = 0;
        foreach (var f in findings)
        {
            if (!f.IsPrivacySensitive) continue;
            var selected = f.Category switch
            {
                "EXIF" or "GPS" or "Device" or "DateTime" or "Author" or "Thumbnail" or "APP1" => opts.StripExifPrivacyTags,
                "XMP" => opts.StripXmp,
                "IPTC" => opts.StripIptc,
                "Comment" => opts.StripComments,
                "PNG Metadata" => opts.StripPngTextTime,
                "WebP EXIF" => opts.StripExifPrivacyTags,
                "WebP XMP" => opts.StripXmp,
                _ => true
            };
            if (selected) count++;
        }
        return count;
    }

    private static string DetectFormatByMagicOnly(byte[] data)
    {
        if (data.Length >= 4 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
            return "JPEG";
        if (data.Length >= 8 && data.AsSpan(0, 8).SequenceEqual(PngSig))
            return "PNG";
        if (data.Length >= 12 &&
            Encoding.ASCII.GetString(data, 0, 4) == "RIFF" &&
            Encoding.ASCII.GetString(data, 8, 4) == "WEBP")
            return "WebP";
        if (data.Length >= 12 && Encoding.ASCII.GetString(data, 4, 4) == "ftyp")
        {
            var brand = Encoding.ASCII.GetString(data, 8, 4);
            if (brand is "heic" or "heix" or "mif1" or "msf1") return "HEIC";
        }
        if (data.Length >= 4 &&
            ((data[0] == 'I' && data[1] == 'I' && data[2] == 42 && data[3] == 0) ||
             (data[0] == 'M' && data[1] == 'M' && data[2] == 0 && data[3] == 42)))
            return "TIFF";

        return "Unknown";
    }

    // ==================== JPEG ====================

    private static ImageScanReport ScanJpeg(string path, byte[] data)
    {
        var findings = new List<MetadataFinding>();
        var hasIcc = false;
        var orientation = 1;
        var hasSof = false;
        var hasSos = false;
        var hasEoi = false;
        var structuralError = (string?)null;
        var width = 0;
        var height = 0;

        var pos = 2;
        while (pos < data.Length)
        {
            if (data[pos] != 0xFF)
            {
                structuralError = $"JPEG 标记流在偏移 {pos} 处错位。";
                break;
            }
            while (pos < data.Length && data[pos] == 0xFF) pos++;
            if (pos >= data.Length)
            {
                structuralError = "JPEG 文件在标记头处意外截断。";
                break;
            }
            var marker = data[pos++];

            if (marker == 0xD9) // EOI
            {
                hasEoi = true;
                break;
            }
            if (marker is >= 0xD0 and <= 0xD7 || marker == 0x01)
                continue; // Standalone RST / TEM

            if (pos + 2 > data.Length)
            {
                structuralError = $"JPEG 标记 0x{marker:X2} 缺少长度字段。";
                break;
            }
            var segLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos, 2));
            if (segLen < 2 || pos + segLen > data.Length)
            {
                structuralError = $"JPEG 标记 0x{marker:X2} 长度越界（segLen={segLen}）。";
                break;
            }
            var payload = data.AsSpan(pos + 2, segLen - 2);

            if (IsJpegSofMarker(marker))
            {
                if (payload.Length < 6)
                {
                    structuralError = "JPEG SOF 帧头长度不足。";
                    break;
                }
                height = BinaryPrimitives.ReadUInt16BigEndian(payload[1..3]);
                width = BinaryPrimitives.ReadUInt16BigEndian(payload[3..5]);
                if (width > 0 && height > 0) hasSof = true;
            }
            else if (marker == 0xE1) // APP1 (EXIF or XMP)
            {
                if (payload.Length >= 6 && Encoding.ASCII.GetString(payload[..6]) == "Exif\0\0")
                {
                    var exifInfo = InspectTiffExif(payload[6..]);
                    if (exifInfo.Orientation is >= 2 and <= 8)
                        orientation = exifInfo.Orientation;
                    findings.AddRange(exifInfo.Findings);
                }
                else if (payload.Length >= 28 && Encoding.ASCII.GetString(payload[..28]).Contains("ns.adobe.com/xap", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new MetadataFinding("XMP", "APP1/XMP", $"包含 XMP 编辑记录/作者元数据（{segLen} 字节）"));
                }
                else
                {
                    findings.Add(new MetadataFinding("APP1", "APP1", $"包含扩展元数据段（{segLen} 字节）"));
                }
            }
            else if (marker == 0xE2 && payload.Length >= 12 && Encoding.ASCII.GetString(payload[..11]) == "ICC_PROFILE")
            {
                hasIcc = true;
            }
            else if (marker == 0xED) // APP13 IPTC
            {
                findings.Add(new MetadataFinding("IPTC", "APP13/IPTC", $"包含 IPTC / Photoshop 元数据段（{segLen} 字节）"));
            }
            else if (marker == 0xFE) // COM (before or AFTER SOS!)
            {
                var txt = Encoding.UTF8.GetString(payload);
                findings.Add(new MetadataFinding("Comment", "COM", $"注释：{Truncate(txt, 60)}"));
            }
            else if (marker == 0xDA) // SOS
            {
                hasSos = true;
                var scanDataStart = pos + segLen;
                var nextMarkerPos = FindNextMarkerAfterEntropyData(data, scanDataStart);
                if (nextMarkerPos < 0 || nextMarkerPos == scanDataStart)
                {
                    structuralError = "JPEG SOS 熵编码数据缺少结束标记或为空。";
                    break;
                }
                pos = nextMarkerPos;
                continue;
            }

            pos += segLen;
        }

        var valid = structuralError is null && hasSof && hasSos && hasEoi && width > 0 && height > 0;
        if (!valid)
        {
            var err = structuralError ?? $"JPEG 结构不完整（SOF={hasSof}, SOS={hasSos}, EOI={hasEoi}, {width}x{height}）。";
            return new ImageScanReport(path, "JPEG", SupportedForLosslessClean: false, data.Length, hasIcc, orientation > 1,
                [.. findings], $"JPEG 文件损坏或截断，拒绝清理：{err}", orientation, IsStructurallyValid: false, width, height);
        }

        var advisory = orientation > 1
            ? $"检测到 EXIF 方向标签 Orientation={orientation}；开启“保留方向标签”后将仅写入最小方向标签并剥离全部隐私字段。"
            : "支持无损段级清理（覆盖全部扫描段与 SOS 后尾段标记，保留 APP2 ICC 色彩配置）。";

        return new ImageScanReport(path, "JPEG", true, data.Length, hasIcc, orientation > 1, [.. findings], advisory,
            orientation, IsStructurallyValid: true, width, height);
    }

    private static byte[] StripJpeg(byte[] data, int sourceOrientation, ImageCleanOptions opts, CancellationToken ct)
    {
        using var ms = new MemoryStream(data.Length);
        ms.Write(data, 0, 2); // SOI

        var orientationInjected = false;
        var needMinimalOrientation = opts.StripExifPrivacyTags && opts.PreserveOrientationTag && sourceOrientation is >= 2 and <= 8;

        var pos = 2;
        while (pos < data.Length)
        {
            ct.ThrowIfCancellationRequested();
            if (data[pos] != 0xFF)
                throw new InvalidDataException($"JPEG 结构在偏移 {pos} 处损坏。");

            var markerStart = pos;
            while (pos < data.Length && data[pos] == 0xFF) pos++;
            if (pos >= data.Length)
                throw new InvalidDataException("JPEG 在标记处意外截断。");
            var marker = data[pos++];

            if (marker == 0xD9) // EOI
            {
                ms.WriteByte(0xFF);
                ms.WriteByte(0xD9);
                break;
            }
            if (marker is >= 0xD0 and <= 0xD7 || marker == 0x01)
            {
                ms.Write(data, markerStart, pos - markerStart);
                continue;
            }
            if (pos + 2 > data.Length)
                throw new InvalidDataException($"JPEG 标记 0x{marker:X2} 缺少长度。");

            var segLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos, 2));
            if (segLen < 2 || pos + segLen > data.Length)
                throw new InvalidDataException($"JPEG 标记 0x{marker:X2} 长度越界。");

            var payload = data.AsSpan(pos + 2, segLen - 2);

            if (marker == 0xDA) // SOS + entropy data, then CONTINUE parsing post-SOS markers!
            {
                if (needMinimalOrientation && !orientationInjected)
                {
                    WriteMinimalJpegOrientationApp1(ms, sourceOrientation);
                    orientationInjected = true;
                }

                var scanDataStart = pos + segLen;
                var nextMarkerPos = FindNextMarkerAfterEntropyData(data, scanDataStart);
                if (nextMarkerPos < 0)
                    throw new InvalidDataException("JPEG SOS 熵编码数据缺少后续标记或 EOI。");

                ms.Write(data, markerStart, nextMarkerPos - markerStart);
                pos = nextMarkerPos;
                continue;
            }

            var strip = false;
            if (marker == 0xE1)
            {
                if (payload.Length >= 6 && Encoding.ASCII.GetString(payload[..6]) == "Exif\0\0")
                    strip = opts.StripExifPrivacyTags;
                else if (payload.Length >= 28 && Encoding.ASCII.GetString(payload[..28]).Contains("ns.adobe.com/xap", StringComparison.OrdinalIgnoreCase))
                    strip = opts.StripXmp;
                else
                    strip = opts.StripExifPrivacyTags;
            }
            else if (marker == 0xED)
            {
                strip = opts.StripIptc;
            }
            else if (marker == 0xFE)
            {
                strip = opts.StripComments;
            }

            if (!strip)
            {
                ms.Write(data, markerStart, (pos - markerStart) + segLen);
                // Place minimal Orientation APP1 right after APP0 (JFIF) if present
                if (marker == 0xE0 && needMinimalOrientation && !orientationInjected)
                {
                    WriteMinimalJpegOrientationApp1(ms, sourceOrientation);
                    orientationInjected = true;
                }
            }
            else if (marker == 0xE1 && needMinimalOrientation && !orientationInjected &&
                     payload.Length >= 6 && Encoding.ASCII.GetString(payload[..6]) == "Exif\0\0")
            {
                WriteMinimalJpegOrientationApp1(ms, sourceOrientation);
                orientationInjected = true;
            }

            pos += segLen;
        }

        return ms.ToArray();
    }

    private static bool IsJpegSofMarker(byte marker) =>
        marker is (>= 0xC0 and <= 0xC3) or (>= 0xC5 and <= 0xC7) or (>= 0xC9 and <= 0xCB) or (>= 0xCD and <= 0xCF);

    private static int FindNextMarkerAfterEntropyData(byte[] data, int start)
    {
        var i = start;
        while (i < data.Length)
        {
            if (data[i] != 0xFF)
            {
                i++;
                continue;
            }
            var markerStart = i;
            while (i < data.Length && data[i] == 0xFF) i++;
            if (i >= data.Length) return -1;

            var code = data[i];
            if (code == 0x00 || (code is >= 0xD0 and <= 0xD7))
            {
                // Byte-stuffed 0xFF00 or restart marker RSTn inside entropy stream
                i++;
                continue;
            }
            return markerStart;
        }
        return -1;
    }

    private static void WriteMinimalJpegOrientationApp1(Stream ms, int orientation)
    {
        var tiff = BuildMinimalOrientationTiff((ushort)orientation);
        // APP1 marker: FF E1 <len> "Exif\0\0" <tiff>
        var segLen = (ushort)(2 + 6 + tiff.Length);
        ms.WriteByte(0xFF);
        ms.WriteByte(0xE1);
        ms.WriteByte((byte)(segLen >> 8));
        ms.WriteByte((byte)(segLen & 0xFF));
        ms.Write("Exif\0\0"u8);
        ms.Write(tiff);
    }

    // ==================== PNG ====================

    private static ImageScanReport ScanPng(string path, byte[] data)
    {
        var findings = new List<MetadataFinding>();
        var hasIcc = false;
        var orientation = 1;
        var hasIhdr = false;
        var hasIdat = false;
        var hasIend = false;
        var width = 0;
        var height = 0;
        var pos = 8;
        var chunkIndex = 0;
        string? err = null;

        while (pos + 12 <= data.Length)
        {
            var len = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos, 4));
            var type = Encoding.ASCII.GetString(data, pos + 4, 4);
            var total = 12L + len;
            if (pos + total > data.Length)
            {
                err = $"PNG 块 {type} 长度越界或文件被截断。";
                break;
            }

            // Verify IEEE 802.3 CRC32 over type + data
            var storedCrc = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos + 8 + (int)len, 4));
            var computedCrc = ComputeCrc32(data.AsSpan(pos + 4, 4 + (int)len));
            if (storedCrc != computedCrc)
            {
                err = $"PNG 块 {type} CRC-32 校验失败（存储 0x{storedCrc:X8} != 计算 0x{computedCrc:X8}）。";
                break;
            }

            if (chunkIndex == 0)
            {
                if (type != "IHDR" || len != 13)
                {
                    err = "PNG 首块必须为 13 字节 IHDR。";
                    break;
                }
                width = (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos + 8, 4));
                height = (int)BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos + 12, 4));
                hasIhdr = width > 0 && height > 0;
            }

            if (type == "IDAT") hasIdat = true;
            else if (type == "iCCP") hasIcc = true;
            else if (type == "eXIf")
            {
                var exif = InspectTiffExif(data.AsSpan(pos + 8, (int)len));
                if (exif.Orientation is >= 2 and <= 8)
                    orientation = exif.Orientation;
                if (exif.Findings.Count > 0)
                    findings.AddRange(exif.Findings);
                else if (exif.Orientation <= 1)
                    // CZ-40: Categorize eXIf under EXIF so StripExifPrivacyTags & StripPngTextTime are decoupled!
                    findings.Add(new MetadataFinding("EXIF", "eXIf", $"{len} 字节 EXIF 元数据块"));
            }
            else if (type is "tEXt" or "zTXt" or "iTXt" or "tIME")
            {
                var preview = type == "tEXt"
                    ? Truncate(Encoding.Latin1.GetString(data, pos + 8, (int)Math.Min(len, 60)).Replace('\0', '='), 60)
                    : $"{len} 字节元数据块";
                findings.Add(new MetadataFinding("PNG Metadata", type, preview));
            }
            else if (type == "IEND")
            {
                if (len != 0)
                {
                    err = "PNG IEND 块长度不为 0。";
                    break;
                }
                hasIend = true;
                pos += (int)total;
                break;
            }

            pos += (int)total;
            chunkIndex++;
        }

        var valid = err is null && hasIhdr && hasIdat && hasIend && width > 0 && height > 0;
        if (!valid)
        {
            var reason = err ?? $"PNG 结构不完整（IHDR={hasIhdr}, IDAT={hasIdat}, IEND={hasIend}, {width}x{height}）。";
            return new ImageScanReport(path, "PNG", SupportedForLosslessClean: false, data.Length, hasIcc, orientation > 1,
                [.. findings], $"PNG 文件损坏或截断，拒绝清理：{reason}", orientation, IsStructurallyValid: false, width, height);
        }

        var advisory = orientation > 1
            ? $"检测到 PNG eXIf 方向标签 Orientation={orientation}；开启“保留方向标签”后将仅写入最小 26 字节方向 eXIf 并剥离全部隐私字段。"
            : "支持 PNG 块级无损清理（保留 IHDR/IDAT/IEND 与 iCCP/sRGB 色彩块，已通过 CRC-32 完整性核验）。";

        return new ImageScanReport(path, "PNG", true, data.Length, hasIcc, orientation > 1, [.. findings], advisory,
            orientation, IsStructurallyValid: true, width, height);
    }

    private static byte[] StripPng(byte[] data, int sourceOrientation, ImageCleanOptions opts, CancellationToken ct)
    {
        using var ms = new MemoryStream(data.Length + 64);
        ms.Write(data, 0, 8);
        var pos = 8;
        var needMinimalOrientation = opts.StripExifPrivacyTags && opts.PreserveOrientationTag && sourceOrientation is >= 2 and <= 8;
        var orientationInjected = false;

        while (pos + 12 <= data.Length)
        {
            ct.ThrowIfCancellationRequested();
            var len = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(pos, 4));
            var type = Encoding.ASCII.GetString(data, pos + 4, 4);
            var total = (int)(12L + len);
            if (pos + total > data.Length)
                throw new InvalidDataException($"PNG 块 {type} 截断。");

            // CZ-40: Decouple eXIf strictly to StripExifPrivacyTags (NOT StripPngTextTime)!
            var strip = type switch
            {
                "eXIf" => opts.StripExifPrivacyTags,
                "tEXt" or "zTXt" or "iTXt" or "tIME" => opts.StripPngTextTime,
                _ => false
            };

            if (!strip)
                ms.Write(data, pos, total);

            // CZ-31: Inject minimal 26-byte Orientation-only eXIf chunk right after IHDR with valid IEEE CRC-32!
            if (type == "IHDR" && needMinimalOrientation && !orientationInjected)
            {
                WriteMinimalPngOrientationExifChunk(ms, sourceOrientation);
                orientationInjected = true;
            }

            pos += total;
            if (type == "IEND") break;
        }
        return ms.ToArray();
    }

    private static void WriteMinimalPngOrientationExifChunk(Stream ms, int orientation)
    {
        var tiff = BuildMinimalOrientationTiff((ushort)orientation);
        var typeAndData = new byte[4 + tiff.Length];
        Encoding.ASCII.GetBytes("eXIf", typeAndData.AsSpan(0, 4));
        tiff.CopyTo(typeAndData, 4);

        var lenBuf = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)tiff.Length);
        var crc = ComputeCrc32(typeAndData);
        var crcBuf = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBuf, crc);

        ms.Write(lenBuf);
        ms.Write(typeAndData);
        ms.Write(crcBuf);
    }

    // ==================== WebP ====================

    private static ImageScanReport ScanWebP(string path, byte[] data)
    {
        var findings = new List<MetadataFinding>();
        var hasIcc = false;
        var orientation = 1;
        var hasImagePayload = false;
        var width = 0;
        var height = 0;
        string? err = null;

        var riffSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4, 4));
        if (riffSize < 4 || 8L + riffSize > data.Length)
        {
            return new ImageScanReport(path, "WebP", SupportedForLosslessClean: false, data.Length, false, false, [],
                $"WebP RIFF 长度无效或文件被截断（riffSize={riffSize}, fileSize={data.Length}）。",
                1, IsStructurallyValid: false);
        }

        var end = (int)(8L + riffSize);
        var pos = 12;
        while (pos < end)
        {
            if (pos + 8 > end)
            {
                err = "WebP 块头被截断。";
                break;
            }
            var fourCc = Encoding.ASCII.GetString(data, pos, 4);
            var size = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 4, 4));
            var padded = size + (size % 2);
            if (pos + 8L + padded > end)
            {
                err = $"WebP 块 {fourCc} 长度越界或截断。";
                break;
            }

            var payload = data.AsSpan(pos + 8, (int)size);
            if (fourCc == "ICCP") hasIcc = true;
            else if (fourCc == "VP8X")
            {
                if (size < 10) { err = "WebP VP8X 块长度不足 10 字节。"; break; }
                width = 1 + (payload[4] | (payload[5] << 8) | (payload[6] << 16));
                height = 1 + (payload[7] | (payload[8] << 8) | (payload[9] << 16));
            }
            else if (fourCc == "VP8 ")
            {
                if (size < 10 || payload[3] != 0x9D || payload[4] != 0x01 || payload[5] != 0x2A)
                {
                    err = "WebP VP8 关键帧头签名无效。";
                    break;
                }
                hasImagePayload = true;
                if (width == 0) width = BinaryPrimitives.ReadUInt16LittleEndian(payload[6..8]) & 0x3FFF;
                if (height == 0) height = BinaryPrimitives.ReadUInt16LittleEndian(payload[8..10]) & 0x3FFF;
            }
            else if (fourCc == "VP8L")
            {
                if (size < 5 || payload[0] != 0x2F)
                {
                    err = "WebP VP8L 无损帧签名无效。";
                    break;
                }
                hasImagePayload = true;
                var bits = BinaryPrimitives.ReadUInt32LittleEndian(payload[1..5]);
                if (width == 0) width = (int)(bits & 0x3FFF) + 1;
                if (height == 0) height = (int)((bits >> 14) & 0x3FFF) + 1;
            }
            else if (fourCc == "ANMF")
            {
                if (size >= 16) hasImagePayload = true;
            }
            else if (fourCc == "EXIF")
            {
                var tiffSpan = payload.Length >= 6 && Encoding.ASCII.GetString(payload[..6]) == "Exif\0\0"
                    ? payload[6..]
                    : payload;
                var exifInfo = InspectTiffExif(tiffSpan);
                if (exifInfo.Orientation is >= 2 and <= 8)
                    orientation = exifInfo.Orientation;
                findings.AddRange(exifInfo.Findings);
            }
            else if (fourCc == "XMP ")
            {
                findings.Add(new MetadataFinding("WebP XMP", "XMP", $"{size} 字节 XMP 隐私块"));
            }

            pos += (int)(8 + padded);
        }

        var valid = err is null && hasImagePayload && width > 0 && height > 0;
        if (!valid)
        {
            var reason = err ?? "WebP 缺少有效的 VP8/VP8L/ANMF 图像帧数据。";
            return new ImageScanReport(path, "WebP", SupportedForLosslessClean: false, data.Length, hasIcc, orientation > 1,
                [.. findings], $"WebP 文件损坏或为空容器，拒绝清理：{reason}", orientation, IsStructurallyValid: false, width, height);
        }

        return new ImageScanReport(path, "WebP", true, data.Length, hasIcc, orientation > 1, [.. findings],
            orientation > 1
                ? $"检测到 WebP EXIF Orientation={orientation}；开启“保留方向标签”后将仅保留最小方向 TIFF 块并清除全部隐私字段。"
                : "支持 WebP RIFF 块级无损清理（保留图像帧与 ICCP 色彩块，并同步修正 VP8X 标志位）。",
            orientation, IsStructurallyValid: true, width, height);
    }

    private static byte[] StripWebP(byte[] data, int sourceOrientation, ImageCleanOptions opts, CancellationToken ct)
    {
        var riffSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4, 4));
        var end = (int)(8L + riffSize);

        var keepMinimalOrientationExif = opts.StripExifPrivacyTags && opts.PreserveOrientationTag && sourceOrientation is >= 2 and <= 8;
        var hasVp8x = false;

        // Pass 1: inspect whether VP8X exists and collect chunks
        var chunks = new List<(string FourCc, byte[] Payload)>();
        var pos = 12;
        while (pos + 8 <= end)
        {
            ct.ThrowIfCancellationRequested();
            var fourCc = Encoding.ASCII.GetString(data, pos, 4);
            var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 4, 4));
            var padded = size + (size % 2);
            if (pos + 8 + padded > end)
                throw new InvalidDataException($"WebP 块 {fourCc} 截断。");

            if (fourCc == "VP8X") hasVp8x = true;

            if (fourCc == "EXIF" && opts.StripExifPrivacyTags)
            {
                if (keepMinimalOrientationExif)
                {
                    chunks.Add(("EXIF", BuildMinimalOrientationTiff((ushort)sourceOrientation)));
                }
            }
            else if (fourCc == "XMP " && opts.StripXmp)
            {
                // stripped
            }
            else
            {
                var payload = new byte[size];
                Buffer.BlockCopy(data, pos + 8, payload, 0, size);
                chunks.Add((fourCc, payload));
            }

            pos += 8 + padded;
        }

        var hasExifAfter = chunks.Any(c => c.FourCc == "EXIF");
        var hasXmpAfter = chunks.Any(c => c.FourCc == "XMP ");

        using var body = new MemoryStream(data.Length);
        body.Write("WEBP"u8);

        Span<byte> lenBytes = stackalloc byte[4];
        foreach (var (fourCc, payload) in chunks)
        {
            if (fourCc == "VP8X" && payload.Length >= 1)
            {
                // Bit 3 (0x08) = EXIF, Bit 2 (0x04) = XMP
                if (hasExifAfter) payload[0] = (byte)(payload[0] | 0x08);
                else payload[0] = (byte)(payload[0] & ~0x08);

                if (hasXmpAfter) payload[0] = (byte)(payload[0] | 0x04);
                else payload[0] = (byte)(payload[0] & ~0x04);
            }

            body.Write(Encoding.ASCII.GetBytes(fourCc));
            BinaryPrimitives.WriteUInt32LittleEndian(lenBytes, (uint)payload.Length);
            body.Write(lenBytes);
            body.Write(payload);
            if ((payload.Length & 1) == 1)
                body.WriteByte(0);
        }

        // Guard: if minimal EXIF was kept without VP8X, standard spec requires VP8X, which source WebP with EXIF already had
        _ = hasVp8x;

        var bodyBytes = body.ToArray();
        var output = new byte[8 + bodyBytes.Length];
        Encoding.ASCII.GetBytes("RIFF").CopyTo(output, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4, 4), (uint)bodyBytes.Length);
        Buffer.BlockCopy(bodyBytes, 0, output, 8, bodyBytes.Length);
        return output;
    }

    // ==================== Real Binary TIFF/EXIF IFD Inspector & Minimal Builder ====================

    private sealed record TiffInspectionResult(int Orientation, List<MetadataFinding> Findings);

    /// <summary>
    /// Synthesizes a 26-byte minimal little-endian TIFF containing strictly ONE tag:
    /// Tag 0x0112 (Orientation, SHORT, count=1, value=orientation), next-IFD=0.
    /// Contains ZERO GPS, Device, DateTime, Author, Software, or Thumbnail data.
    /// </summary>
    public static byte[] BuildMinimalOrientationTiff(ushort orientation)
    {
        if (orientation is < 1 or > 8) orientation = 1;
        var buf = new byte[26];
        buf[0] = (byte)'I';
        buf[1] = (byte)'I';
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(2, 2), 42);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), 8);      // IFD0 offset = 8
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), 1);      // 1 entry
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(10, 2), 0x0112);// Tag Orientation
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 3);     // Type SHORT
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(14, 4), 1);     // Count 1
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(18, 2), orientation);
        // bytes 20..21 padding = 0; bytes 22..25 next IFD = 0
        return buf;
    }

    private static ushort ReadTiffU16(ReadOnlySpan<byte> tiff, int offset, bool little) => little
        ? BinaryPrimitives.ReadUInt16LittleEndian(tiff.Slice(offset, 2))
        : BinaryPrimitives.ReadUInt16BigEndian(tiff.Slice(offset, 2));

    private static uint ReadTiffU32(ReadOnlySpan<byte> tiff, int offset, bool little) => little
        ? BinaryPrimitives.ReadUInt32LittleEndian(tiff.Slice(offset, 4))
        : BinaryPrimitives.ReadUInt32BigEndian(tiff.Slice(offset, 4));

    private static TiffInspectionResult InspectTiffExif(ReadOnlySpan<byte> tiff)
    {
        var findings = new List<MetadataFinding>();
        var orientation = 1;

        if (tiff.Length < 8)
        {
            findings.Add(new MetadataFinding("EXIF", "EXIF/Raw", $"不可解析的 EXIF 块（{tiff.Length} 字节）"));
            return new TiffInspectionResult(orientation, findings);
        }

        var little = tiff[0] == 'I' && tiff[1] == 'I';
        var big = tiff[0] == 'M' && tiff[1] == 'M';
        if (!little && !big)
        {
            findings.Add(new MetadataFinding("EXIF", "EXIF/Raw", $"非标准 TIFF 字节序（{tiff.Length} 字节）"));
            return new TiffInspectionResult(orientation, findings);
        }

        var magic = ReadTiffU16(tiff, 2, little);
        if (magic != 42)
        {
            findings.Add(new MetadataFinding("EXIF", "EXIF/InvalidMagic", $"非标准 TIFF 魔数 {magic}"));
            return new TiffInspectionResult(orientation, findings);
        }

        var ifdOffset = (int)ReadTiffU32(tiff, 4, little);
        if (ifdOffset < 8 || ifdOffset + 2 > tiff.Length)
        {
            findings.Add(new MetadataFinding("EXIF", "EXIF/InvalidIFD", "EXIF IFD0 偏移无效"));
            return new TiffInspectionResult(orientation, findings);
        }

        var count = ReadTiffU16(tiff, ifdOffset, little);
        var entryStart = ifdOffset + 2;
        var hasOtherTags = false;

        for (var i = 0; i < count; i++)
        {
            var off = entryStart + i * 12;
            if (off + 12 > tiff.Length) break;

            var tag = ReadTiffU16(tiff, off, little);
            var type = ReadTiffU16(tiff, off + 2, little);
            var valCount = ReadTiffU32(tiff, off + 4, little);

            switch (tag)
            {
                case 0x0112: // Orientation (NOT privacy sensitive)
                    if (type == 3 && valCount >= 1)
                    {
                        var val = ReadTiffU16(tiff, off + 8, little);
                        if (val is >= 1 and <= 8) orientation = val;
                    }
                    break;
                case 0x8825: // GPSInfo IFD pointer
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("GPS", "EXIF/GPSInfo(0x8825)", "检测到精确 TIFF GPSInfo IFD 位置元数据指针"));
                    break;
                case 0x010F:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("Device", "EXIF/Make(0x010F)", $"设备厂商：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x0110:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("Device", "EXIF/Model(0x0110)", $"设备型号：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x0131:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("Device", "EXIF/Software(0x0131)", $"编辑软件：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x0132:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("DateTime", "EXIF/DateTime(0x0132)", $"时间：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x013B:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("Author", "EXIF/Artist(0x013B)", $"作者：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x8298:
                    hasOtherTags = true;
                    findings.Add(new MetadataFinding("Author", "EXIF/Copyright(0x8298)", $"版权：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
                    break;
                case 0x8769: // Sub-ExifIFD
                    hasOtherTags = true;
                    var subOffset = (int)ReadTiffU32(tiff, off + 8, little);
                    InspectSubExifIfd(tiff, subOffset, little, findings);
                    break;
                default:
                    hasOtherTags = true;
                    break;
            }
        }

        // Check IFD1 (embedded thumbnail!)
        var nextIfdPos = entryStart + count * 12;
        if (nextIfdPos + 4 <= tiff.Length)
        {
            var nextIfdOffset = ReadTiffU32(tiff, nextIfdPos, little);
            if (nextIfdOffset != 0)
            {
                hasOtherTags = true;
                findings.Add(new MetadataFinding("Thumbnail", "EXIF/IFD1", "检测到内嵌缩略图 IFD1（可能泄露裁剪前原始画面）"));
            }
        }

        // If TIFF had non-orientation tags not individually categorized above, still flag general EXIF privacy finding!
        if (hasOtherTags && findings.Count == 0)
        {
            findings.Add(new MetadataFinding("EXIF", "EXIF/IFD0", $"包含其他 EXIF 元数据标签（共 {count} 项）"));
        }

        return new TiffInspectionResult(orientation, findings);
    }

    private static void InspectSubExifIfd(ReadOnlySpan<byte> tiff, int subOffset, bool little, List<MetadataFinding> findings)
    {
        if (subOffset < 8 || subOffset + 2 > tiff.Length) return;

        var count = ReadTiffU16(tiff, subOffset, little);
        var foundSpecific = false;
        for (var i = 0; i < count; i++)
        {
            var off = subOffset + 2 + i * 12;
            if (off + 12 > tiff.Length) break;
            var tag = ReadTiffU16(tiff, off, little);
            var type = ReadTiffU16(tiff, off + 2, little);
            var valCount = ReadTiffU32(tiff, off + 4, little);

            if (tag == 0x9003)
            {
                foundSpecific = true;
                findings.Add(new MetadataFinding("DateTime", "EXIF/DateTimeOriginal(0x9003)", $"拍摄时间：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
            }
            else if (tag == 0x9004)
            {
                foundSpecific = true;
                findings.Add(new MetadataFinding("DateTime", "EXIF/DateTimeDigitized(0x9004)", $"数字化时间：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
            }
            else if (tag == 0x9286)
            {
                foundSpecific = true;
                findings.Add(new MetadataFinding("Comment", "EXIF/UserComment(0x9286)", "包含 EXIF 用户备注"));
            }
            else if (tag is 0xA431 or 0xA433 or 0xA434) // BodySerialNumber / LensMake / LensModel
            {
                foundSpecific = true;
                findings.Add(new MetadataFinding("Device", $"EXIF/0x{tag:X4}", $"相机/镜头序列信息：{ReadAsciiTagPreview(tiff, off, type, valCount, little)}"));
            }
        }
        if (!foundSpecific && count > 0)
            findings.Add(new MetadataFinding("EXIF", "EXIF/ExifIFD", $"包含子 EXIF 元数据（{count} 项）"));
    }

    private static string ReadAsciiTagPreview(ReadOnlySpan<byte> tiff, int entryOffset, ushort type, uint valCount, bool little)
    {
        if (type != 2 || valCount == 0 || valCount > 256) return $"({valCount} bytes)";
        ReadOnlySpan<byte> raw;
        if (valCount <= 4)
        {
            raw = tiff.Slice(entryOffset + 8, (int)valCount);
        }
        else
        {
            var dataOffset = (int)(little
                ? BinaryPrimitives.ReadUInt32LittleEndian(tiff.Slice(entryOffset + 8, 4))
                : BinaryPrimitives.ReadUInt32BigEndian(tiff.Slice(entryOffset + 8, 4)));
            if (dataOffset < 0 || dataOffset + valCount > tiff.Length) return "(offset out of range)";
            raw = tiff.Slice(dataOffset, (int)valCount);
        }
        var str = Encoding.Latin1.GetString(raw).TrimEnd('\0', ' ');
        return Truncate(str, 48);
    }

    private static string WriteNewExclusiveCopy(string dir, string baseName, string ext, string sourceFull, byte[] content)
    {
        for (var idx = 0; idx < 10_000; idx++)
        {
            var candidate = idx == 0
                ? Path.Combine(dir, baseName + ext)
                : Path.Combine(dir, $"{baseName}_{idx}{ext}");
            var fullCandidate = Path.GetFullPath(candidate);
            if (string.Equals(fullCandidate, sourceFull, StringComparison.OrdinalIgnoreCase))
                continue;

            try
            {
                using var fs = new FileStream(fullCandidate, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                fs.Write(content, 0, content.Length);
                fs.Flush(true);
                return fullCandidate;
            }
            catch (IOException) when (File.Exists(fullCandidate))
            {
                // Concurrent caller won this filename — retry next suffix atomically!
            }
        }
        throw new IOException("无法为清理副本分配不冲突的新文件名（超过 10000 次尝试）。");
    }

    private static void TryDeleteFileQuietly(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var c = i;
            for (var k = 0; k < 8; k++)
                c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        return table;
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> span)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var b in span)
            crc = Crc32Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        return crc ^ 0xFFFFFFFFu;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "...";
}
