using System.IO.Compression;
using System.Text;
using System.Text.Json;
using ClaudeZone.Core.Apps;
using ClaudeZone.Core.Environment;
using ClaudeZone.Core.Policy;
using ClaudeZone.Core.Security;
using ClaudeZone.Core.SystemCheck;
using ClaudeZone.Core.Wfp;

namespace ClaudeZone.Core.Diagnostics;

public sealed record SavedWorkspaceProfile(
    string ProfileId,
    string DisplayName,
    WorkspaceMode Mode,
    string TemplateId,
    string? WorkUsername,
    string? SharedFolderPath,
    string? FirstHopRedacted,
    string? FinalHopRedacted,
    string? ExpectedExitIPv4,
    string? SecretVaultId,
    DateTimeOffset UpdatedUtc,
    string? EncryptedSecretsBase64 = null);

/// <summary>
/// Manages multiple named workspace profiles (with DPAPI secret vault references — never plaintext passwords)
/// and exports strictly redacted diagnostic ZIP bundles (V1.1 Ch.19 &amp; Appendix C/E, CZ-06, CZ-27, CZ-35, CZ-41).
/// </summary>
public sealed class ProfileAndDiagnosticManager
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _profilesPath;

    public ProfileAndDiagnosticManager(string profilesPath)
    {
        _profilesPath = Path.GetFullPath(profilesPath);
    }

    public List<SavedWorkspaceProfile> LoadProfiles()
    {
        if (!File.Exists(_profilesPath)) return [];
        var json = File.ReadAllText(_profilesPath, Encoding.UTF8);
        var profiles = JsonSerializer.Deserialize<List<SavedWorkspaceProfile>>(json, JsonOpts) ?? throw new InvalidDataException();
        if (profiles.Any(p => p == null || string.IsNullOrWhiteSpace(p.ProfileId) || !Enum.IsDefined(p.Mode)))
            throw new InvalidDataException("档案内容不完整。");
        return profiles;
    }

    public SavedWorkspaceProfile? GetProfile(string profileId) =>
        LoadProfiles().FirstOrDefault(p => string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase));

    public void SaveProfile(SavedWorkspaceProfile profile)
    {
        if (string.IsNullOrWhiteSpace(profile.ProfileId))
            throw new ArgumentException("ProfileId 不能为空。");

        var list = LoadProfiles();
        list.RemoveAll(p => string.Equals(p.ProfileId, profile.ProfileId, StringComparison.OrdinalIgnoreCase));
        // Always scrub raw URI credentials from display fields before persistence
        list.Add(Sanitize(profile));
        WriteAtomic(list);
    }

    private static SavedWorkspaceProfile Sanitize(SavedWorkspaceProfile profile) => profile with
        {
            FirstHopRedacted = profile.FirstHopRedacted is null ? null : Redaction.SanitizeText(profile.FirstHopRedacted),
            FinalHopRedacted = profile.FinalHopRedacted is null ? null : Redaction.SanitizeText(profile.FinalHopRedacted),
            EncryptedSecretsBase64 = null, // Never persist raw secret blobs inside profiles JSON
            UpdatedUtc = DateTimeOffset.UtcNow
        };


    public bool DeleteProfile(string profileId)
    {
        var list = LoadProfiles();
        var count = list.RemoveAll(p => string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase));
        if (count > 0) WriteAtomic(list);
        return count > 0;
    }

    public string ExportProfilesRedacted(string exportJsonPath)
    {
        var full = Path.GetFullPath(exportJsonPath);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var profiles = LoadProfiles().Select(p => p with
        {
            SecretVaultId = null,
            EncryptedSecretsBase64 = null,
            FirstHopRedacted = p.FirstHopRedacted is null ? null : Redaction.SanitizeText(p.FirstHopRedacted),
            FinalHopRedacted = p.FinalHopRedacted is null ? null : Redaction.SanitizeText(p.FinalHopRedacted)
        }).ToArray();

        var json = Redaction.SanitizeText(JsonSerializer.Serialize(profiles, JsonOpts), redactIdentityPaths: true);
        File.WriteAllText(full, json, new UTF8Encoding(false));
        return full;
    }

    public int ImportProfiles(string importJsonPath)
    {
        var full = Path.GetFullPath(importJsonPath);
        if (!File.Exists(full)) throw new FileNotFoundException($"找不到配置备份文件：{full}");

        if (new FileInfo(full).Length > 8 * 1024 * 1024) throw new InvalidDataException("档案文件过大。");
        var imported = new ProfileAndDiagnosticManager(full).LoadProfiles();
        var changes = new Dictionary<string, SavedWorkspaceProfile>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in imported)
            changes[p.ProfileId] = Sanitize(p with { SecretVaultId = null });
        if (changes.Count == 0) return 0;
        var list = LoadProfiles();
        list.RemoveAll(p => changes.ContainsKey(p.ProfileId));
        list.AddRange(changes.Values);
        WriteAtomic(list);
        return changes.Count;
    }

    private void WriteAtomic(List<SavedWorkspaceProfile> list)
    {
        var dir = Path.GetDirectoryName(_profilesPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = _profilesPath + ".tmp";
        var json = JsonSerializer.Serialize(list, JsonOpts);
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var sw = new StreamWriter(fs, new UTF8Encoding(false)))
        {
            sw.Write(json);
            sw.Flush();
            fs.Flush(true);
        }
        File.Move(tmp, _profilesPath, overwrite: true);
    }

    /// <summary>
    /// Exports a sanitized diagnostic ZIP package.
    /// Hard guarantee (CZ-06): runs Redaction.SanitizeText(..., redactIdentityPaths: true) over EVERY file entry
    /// and NEVER includes DPAPI blobs, node passwords, Cookies, API keys, tokens, SIDs, or user profile paths.
    /// </summary>
    public static string ExportSanitizedDiagnosticZip(
        string outputZipPath,
        string? rawAuditLogText = null,
        IEnumerable<SavedWorkspaceProfile>? profiles = null,
        UnifiedEvidenceSnapshot? evidenceSnapshot = null)
    {
        var fullZip = Path.GetFullPath(outputZipPath);
        var dir = Path.GetDirectoryName(fullZip);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);


        var edition = WindowsEditionChecker.InspectCurrentHost();
        var hostNet = HostNetworkInspector.InspectCurrentHost();
        var envSnap = WindowsEnvironmentInspector.ReadCurrentSnapshotReadOnly();
        var cowork = CoworkCompatibilityInspector.InspectCurrentHost();
        var chrome = ChromeWorkspaceManager.DetectChrome();
        var desktop = ClaudeAppsManager.DetectClaudeDesktop();
        var cli = ClaudeAppsManager.DetectClaudeCodeCli();

        WfpAuditSnapshot? wfp = null;
        try { wfp = WfpPolicyEngine.InspectClaudeZoneFilters(); } catch { }

        var staging = fullZip + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var archive = ZipFile.Open(staging, ZipArchiveMode.Create))
            {

                // CZ-06: Strict structured field WHITELIST export (never dumps raw unfiltered objects or secret fields!)
                WriteSanitizedEntry(archive, "01-system-and-network.json", JsonSerializer.Serialize(new
                {
                    product = ProductConstants.ProductDisplayName,
                    candidateVersion = BuildInfo.CandidateVersion,
                    commitSha = BuildInfo.CommitSha,
                    exportedUtc = DateTimeOffset.UtcNow,
                    edition = new
                    {
                        edition.ProductName,
                        edition.EditionId,
                        edition.DisplayVersion,
                        edition.BuildNumber,
                        edition.IsSingleLanguageLocked,
                        edition.SupportsCompleteMode
                    },
                    hostNetwork = new
                    {
                        hostNet.RecommendedPhysicalIfIndex,
                        hostNet.RecommendedPhysicalName,
                        hostNet.SystemProxyEnabled,
                        hostNet.HostTunnelDetected,
                        hostNet.FakeIpDetected,
                        physicalAdapterCount = hostNet.PhysicalAdapters.Length,
                        virtualAdapterCount = hostNet.VirtualOrTunnelAdapters.Length
                    },
                    wfp = wfp is null ? null : new
                    {
                        wfp.QuerySucceeded,
                        wfp.AccessDenied,
                        wfp.ProviderPresent,
                        wfp.SubLayerPresent,
                        wfp.TotalClaudeZoneFilters,
                        wfp.PersistentFilters,
                        wfp.DynamicFilters,
                        wfp.DisabledFilters
                    }
                }, JsonOpts));

                WriteSanitizedEntry(archive, "02-environment-snapshot.json", JsonSerializer.Serialize(new
                {
                    envSnap.CapturedUtc,
                    envSnap.SystemTimeZoneId,
                    envSnap.DynamicDaylightTimeDisabled,
                    envSnap.AutoTimeZoneDisabled,
                    envSnap.W32TimeRunning,
                    envSnap.SystemNonUnicodeLocale,
                    envSnap.SystemPreferredUiLanguage,
                    envSnap.AccountDisplayLanguage,
                    envSnap.AccountCultureName,
                    envSnap.AccountGeoId,
                    envSnap.AccountShortDate,
                    envSnap.AccountUses24HourClock,
                    envSnap.AccountMeasurementSystem,
                    readErrorCount = envSnap.ReadErrors?.Count ?? 0
                }, JsonOpts));

                WriteSanitizedEntry(archive, "03-apps-and-cowork.json", JsonSerializer.Serialize(new
                {
                    chrome = new { chrome.Installed, chrome.Version, chrome.InstallScope },
                    claudeDesktop = new { desktop.Installed, desktop.Version },
                    claudeCodeCli = new { cli.Installed, cli.Version },
                    cowork = new
                    {
                        cowork.ClaudeDesktopDetected,
                        cowork.VirtualMachinePlatformPresent,
                        cowork.VirtualMachinePlatformRunning,
                        cowork.HasLocalSystemServiceRisk,
                        serviceCount = cowork.DetectedCoworkServices.Length,
                        cowork.LocalDesktopConclusion,
                        cowork.SystemServiceConclusion,
                        cowork.VirtualNetworkConclusion,
                        cowork.CloudTaskConclusion
                    }
                }, JsonOpts));

                if (profiles is not null)
                {
                    var scrubbedProfiles = profiles.Select(p => new
                    {
                        p.ProfileId,
                        p.DisplayName,
                        p.Mode,
                        p.TemplateId,
                        p.ExpectedExitIPv4,
                        p.UpdatedUtc
                    }).ToArray();
                    WriteSanitizedEntry(archive, "04-profiles-redacted.json", JsonSerializer.Serialize(scrubbedProfiles, JsonOpts));
                }

                if (evidenceSnapshot is not null)
                {
                    WriteSanitizedEntry(archive, "05-unified-evidence.json", JsonSerializer.Serialize(new
                    {
                        evidenceSnapshot.CandidateVersion,
                        evidenceSnapshot.CommitSha,
                        evidenceSnapshot.Epoch,
                        evidenceSnapshot.CapturedUtc,
                        items = evidenceSnapshot.Items.Select(i => new { i.CategoryCode, i.CheckId, i.Title, i.Status, i.EvidenceSource, i.Summary, i.CheckedUtc, i.ExpiresUtc }).ToArray()
                    }, JsonOpts));
                }

                if (!string.IsNullOrEmpty(rawAuditLogText))
                {
                    WriteSanitizedEntry(archive, "06-sanitized-logs.txt", rawAuditLogText);
                }

            }
            File.Move(staging, fullZip, overwrite: true);
        }
        finally { if (File.Exists(staging)) File.Delete(staging); }
        return fullZip;
    }

    private static void WriteSanitizedEntry(ZipArchive archive, string entryName, string content)
    {
        var safeContent = Redaction.SanitizeText(content, redactIdentityPaths: true);
        var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using var stream = entry.Open();
        using var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        writer.Write(safeContent);
    }
}
