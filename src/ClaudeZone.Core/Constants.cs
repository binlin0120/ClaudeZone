namespace ClaudeZone.Core;

public static class ProductConstants
{
    public const string ProductDisplayName = "Claude Zone";
    public const string InternalId = "ClaudeZone";
    public static string Version => BuildInfo.CandidateVersion;

    public const string ServiceName = "ClaudeZoneService";
    public const string PipeName = "ClaudeZone.Policy";

    // Dedicated protected root for HMAC-signed manifests, unified DPAPI secret vault, and machine baseline (CZ-03, CZ-22, CZ-43)
    public static string ProtectedProgramDataRoot =>
        Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.CommonApplicationData), InternalId);

    public static string ProtectedSecretsDirectory =>
        Path.Combine(ProtectedProgramDataRoot, "secrets");

    public static string MachineEnvironmentBaselinePath =>
        Path.Combine(ProtectedProgramDataRoot, "machine-env-baseline.json");

    // Dedicated WFP identifiers (strictly isolated from Windows Firewall & third-party VPNs)
    public static readonly Guid WfpProviderKey = new("8E5A4C2B-9D17-4A72-B6E1-4F2C90C11A01");
    public static readonly Guid WfpSubLayerKey = new("8E5A4C2B-9D17-4A72-B6E1-4F2C90C11A02");

    public const string WfpProviderName = "ClaudeZone.WfpProvider";
    public const string WfpProviderDescription = "Claude Zone dedicated native workspace network isolation provider";
    public const string WfpSubLayerName = "ClaudeZone.WfpSubLayer";
    public const string WfpSubLayerDescription = "Claude Zone dedicated high-priority sublayer for work-account isolation";
    public const ushort WfpSubLayerWeight = 0xFFFF;

    public const ushort DefaultGatewayPort = 18443;
    public const int MinimumAgreeingExitProbes = 2;
    public const int DefaultLeaseSeconds = 25;
}
