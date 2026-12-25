using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ClaudeZone.Core.Security;

/// <summary>
/// Strict current-user / service-identity DPAPI secret store.
/// NEVER passes CRYPTPROTECT_LOCAL_MACHINE (0x4), so standard user accounts cannot decrypt service secrets.
/// </summary>
public static class DpapiSecretStore
{
    private const uint CryptProtectUiForbidden = 0x1;
    // Explicitly NOT using CRYPTPROTECT_LOCAL_MACHINE (0x4)!
    private const uint StrictUserScopeFlags = CryptProtectUiForbidden;

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ClaudeZone.DPAPI.UserScope.v1");

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static byte[] ProtectBytes(ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.IsEmpty) throw new ArgumentException("Secret payload cannot be empty.", nameof(plaintext));

        var inBlob = AllocBlob(plaintext);
        var entBlob = AllocBlob(Entropy);
        DataBlob outBlob = default;
        try
        {
            if (!CryptProtectData(ref inBlob, ProductConstants.InternalId, ref entBlob, IntPtr.Zero, IntPtr.Zero, StrictUserScopeFlags, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI user-scope encryption failed.");
            }
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            FreeUnmanagedZeroed(inBlob);
            FreeUnmanagedZeroed(entBlob);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    public static byte[] UnprotectBytes(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.IsEmpty) throw new ArgumentException("Ciphertext cannot be empty.", nameof(ciphertext));

        var inBlob = AllocBlob(ciphertext);
        var entBlob = AllocBlob(Entropy);
        DataBlob outBlob = default;
        try
        {
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, StrictUserScopeFlags, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DPAPI user-scope decryption failed (wrong account identity or corrupted secret).");
            }
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            FreeUnmanagedZeroed(inBlob);
            FreeUnmanagedZeroed(entBlob);
            if (outBlob.pbData != IntPtr.Zero)
            {
                ZeroPtr(outBlob.pbData, outBlob.cbData);
                LocalFree(outBlob.pbData);
            }
        }
    }

    public static string ProtectStringToBase64(string secret)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            return Convert.ToBase64String(ProtectBytes(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string UnprotectStringFromBase64(string base64)
    {
        var cipher = Convert.FromBase64String(base64);
        var plain = UnprotectBytes(cipher);
        try
        {
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static void RestrictDirectoryToOwnerAndAdmins(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        var dirInfo = new DirectoryInfo(directoryPath);
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var currentSid = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Cannot resolve current Windows SID.");
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        acl.AddAccessRule(new FileSystemAccessRule(currentSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));

        dirInfo.SetAccessControl(acl);
    }

    private static DataBlob AllocBlob(ReadOnlySpan<byte> data)
    {
        var ptr = Marshal.AllocHGlobal(data.Length);
        Marshal.Copy(data.ToArray(), 0, ptr, data.Length);
        return new DataBlob { cbData = data.Length, pbData = ptr };
    }

    private static void FreeUnmanagedZeroed(DataBlob blob)
    {
        if (blob.pbData == IntPtr.Zero) return;
        ZeroPtr(blob.pbData, blob.cbData);
        Marshal.FreeHGlobal(blob.pbData);
    }

    private static unsafe void ZeroPtr(IntPtr ptr, int length)
    {
        if (ptr == IntPtr.Zero || length <= 0) return;
        CryptographicOperations.ZeroMemory(new Span<byte>((void*)ptr, length));
    }
}
