using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ClaudeZone.Core.Apps;
using Microsoft.Win32.SafeHandles;

namespace ClaudeZone.Core.Wfp;

// Path-based grants must not follow replacement files on writable data drives.
internal sealed class AppImageLease : IDisposable
{
    internal string Identity { get; private set; } = "";
    private readonly List<SafeFileHandle> _handles = [];

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int GetPackagePathByFullName(string name,ref uint length,StringBuilder buffer);

    internal static bool StoreImage(string image)
    {
        if (!Path.GetFileName(image).Equals("WinStore.App.exe",StringComparison.OrdinalIgnoreCase)) return false;
        var root = Path.GetDirectoryName(image);
        var name = Path.GetFileName(root);
        if (name?.Split('_') is not ["Microsoft.WindowsStore",_,_,"","8wekyb3d8bbwe"]) return false;
        return RegisteredRoot(name,root!);
    }

    internal static bool CoworkImage(string image, bool store)
    {
        const string suffix = @"\app\resources\cowork-svc.exe";
        if (!Path.IsPathFullyQualified(image) || !image.EndsWith(suffix,StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFullPath(image),image,StringComparison.OrdinalIgnoreCase)) return false;
        var root=image[..^suffix.Length];
        var name=Path.GetFileName(root);
        if (name.Split('_') is not [var product,_,_,"",var publisher] ||
            product+"_"+publisher != (store ? DesktopPackage.Family : DesktopPackage.DirectFamily) || !RegisteredRoot(name,root)) return false;
        // The registered MSIX root itself may be a Windows-managed reparse point.
        for (var part=image; part!=root; part=Path.GetDirectoryName(part)!)
            if (File.GetAttributes(part).HasFlag(FileAttributes.ReparsePoint)) return false;
        return DesktopInstaller.Trusted(image) && Publisher(image)=="Anthropic, PBC";
    }

    private static bool RegisteredRoot(string name,string root)
    {
        var path = new StringBuilder(512);
        uint length = (uint)path.Capacity;
        return GetPackagePathByFullName(name,ref length,path)==0 && path.ToString().Equals(root,StringComparison.OrdinalIgnoreCase);
    }

    internal static bool UuClientPath(string image) => image.EndsWith(@"\bin\GameViewer.exe",StringComparison.OrdinalIgnoreCase);

    private static readonly string[] ProtectedNames = ["anthropic","claude","cowork","chrome","chromium","msedge","webview",
        "firefox","browser","浏览器","brave","vivaldi","opera","iexplore","webkit","wechatappex","gameviewer","electron",
        "powershell","pwsh","python","node.exe","wscript","cscript","dotnet","rundll32","mshta","curl.exe","wget.exe",
        "svchost","cmd.exe","wsl.exe","bash.exe","java.exe","javaw.exe","code.exe","cursor.exe","proxy","service.exe"];

    private static bool Protected(string text) => ProtectedNames.Any(t=>text.Contains(t,StringComparison.OrdinalIgnoreCase));

    internal static bool Ordinary(string image)
    {
        var name=Path.GetFileName(image);
        return !Protected(image) && !image.StartsWith(System.Environment.GetFolderPath(System.Environment.SpecialFolder.Windows)+"\\",StringComparison.OrdinalIgnoreCase)
            && !name.Equals("WinStore.App.exe",StringComparison.OrdinalIgnoreCase) && InstalledApps.IconPath(image)!=null;
    }

    // The picker can only preselect candidates. Check the signed identity again while the image is locked.
    internal static bool Candidate(string image, AppMode mode) => mode switch
    {
        AppMode.Direct => UuClientPath(image) || Ordinary(image) || StoreImage(image),
        AppMode.UuDirect => UuClientPath(image),
        AppMode.ClientDirect => Ordinary(image),
        _ => false
    };

    private static string Publisher(string image)
    {
#pragma warning disable SYSLIB0057
        using var certificate=X509Certificate.CreateFromSignedFile(image);
#pragma warning restore SYSLIB0057
        using var signer=X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return signer.GetNameInfo(X509NameType.SimpleName,false);
    }

    private static bool VerifiedClient(string image)
    {
        if (!DesktopInstaller.Trusted(image)) return false;
        var info=FileVersionInfo.GetVersionInfo(image);
        var publisher=Publisher(image);
        if (InstalledApps.WeChatImage(image))
        {
            var name=Path.GetFileNameWithoutExtension(image);
            return publisher=="Tencent Technology (Shenzhen) Company Limited" &&
                info.CompanyName is "Tencent" or "Tencent Technology (Shenzhen) Company Limited" &&
                (string.IsNullOrWhiteSpace(info.OriginalFilename) || string.Equals(info.OriginalFilename,Path.GetFileName(image),StringComparison.OrdinalIgnoreCase)) &&
                (string.Equals(info.ProductName,name,StringComparison.OrdinalIgnoreCase) || info.ProductName=="微信") &&
                (string.Equals(info.FileDescription,name,StringComparison.OrdinalIgnoreCase) || info.FileDescription=="微信");
        }
        if (UuClientPath(image)) return info.OriginalFilename=="GameViewer.exe" && info.ProductName=="网易UU远程" &&
            info.CompanyName=="NetEase" && publisher=="NetEase (Hangzhou) Network Co., Ltd";
        return Ordinary(image) && !string.IsNullOrWhiteSpace(publisher) && !string.IsNullOrWhiteSpace(info.ProductName) &&
            string.Equals(info.OriginalFilename,Path.GetFileName(image),StringComparison.OrdinalIgnoreCase) &&
            !Protected($"{publisher} {info.ProductName} {info.CompanyName} {info.FileDescription} {info.InternalName} {info.OriginalFilename}");
    }

    internal static AppImageLease Open(string image,AppMode mode)
    {
        if (!WfpPolicyEngine.LocalImage(image) || !Candidate(image,mode)) throw new InvalidDataException();
        var lease = new AppImageLease();
        var store = mode==AppMode.Direct && StoreImage(image);
        try
        {
            var dir = image[..3];
            foreach (var part in image[3..].Split('\\'))
            {
                dir = Path.Combine(dir,part);
                bool file = dir == image;
                // OPEN_EXISTING, OPEN_REPARSE_POINT, BACKUP_SEMANTICS for directories. No delete sharing.
                var handle = CreateFileW(dir,0,file ? 1u : 3u,0,3,0x00200000u | (file ? 0u : 0x02000000u),0);
                lease._handles.Add(handle);
                if (handle.IsInvalid) throw new IOException("应用正被更新或无法锁定。");
            }
            if (!WfpPolicyEngine.LocalImage(image) || !(store ? StoreImage(image) : VerifiedClient(image)))
                throw new InvalidDataException("应用签名未通过核验。");
            // Pin the exact executable, including the signature, not just the publisher display name.
            using var stream = File.OpenRead(image);
            lease.Identity = Convert.ToHexString(SHA256.HashData(stream));
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }

    public void Dispose()
    {
        foreach (var handle in _handles) handle.Dispose();
        _handles.Clear();
    }
}
