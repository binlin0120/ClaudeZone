using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ClaudeZone.Core.Security;

public sealed record RouteCredentialSecret(
    string SecretId,
    string? FirstHopUsername,
    string? FirstHopPassword,
    string? FinalHopUsername,
    string? FinalHopPassword,
    DateTimeOffset UpdatedUtc);

/// <summary>
/// Production user/service-scope DPAPI encrypted secret vault (CZ-06).
/// Ensures node credentials NEVER travel via CLI command-line arguments and NEVER sit in plaintext JSON or diagnostic bundles.
/// </summary>
public sealed class DpapiSecretVault
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _vaultDirectory;

    public DpapiSecretVault(string vaultDirectory)
    {
        _vaultDirectory = Path.GetFullPath(vaultDirectory);
    }

    public string VaultDirectory => _vaultDirectory;

    public string StoreRouteSecret(RouteCredentialSecret secret)
    {
        ValidateSecretId(secret.SecretId);
        DpapiSecretStore.RestrictDirectoryToOwnerAndAdmins(_vaultDirectory);

        var filePath = GetSecretPath(secret.SecretId);
        var jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(secret, JsonOpts));
        try
        {
            var cipher = DpapiSecretStore.ProtectBytes(jsonBytes);
            var tmp = filePath + ".tmp";
            File.WriteAllBytes(tmp, cipher);
            File.Move(tmp, filePath, overwrite: true);
            return filePath;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public RouteCredentialSecret? LoadRouteSecret(string secretId)
    {
        ValidateSecretId(secretId);
        var filePath = GetSecretPath(secretId);
        if (!File.Exists(filePath)) return null;

        var cipher = File.ReadAllBytes(filePath);
        var plain = DpapiSecretStore.UnprotectBytes(cipher);
        try
        {
            var json = Encoding.UTF8.GetString(plain);
            return JsonSerializer.Deserialize<RouteCredentialSecret>(json, JsonOpts);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public bool DeleteRouteSecret(string secretId)
    {
        ValidateSecretId(secretId);
        var filePath = GetSecretPath(secretId);
        if (!File.Exists(filePath)) return false;
        File.Delete(filePath);
        return true;
    }

    private string GetSecretPath(string secretId) => Path.Combine(_vaultDirectory, secretId + ".dpapi");

    private static void ValidateSecretId(string secretId)
    {
        if (string.IsNullOrWhiteSpace(secretId) || secretId.Length > 64 ||
            secretId.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '_')))
        {
            throw new ArgumentException("凭据 ID 仅允许字母、数字、连字符和下划线，防止路径穿越。");
        }
    }
}
