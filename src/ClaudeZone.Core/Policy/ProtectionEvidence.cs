using System.Text.Json.Serialization;

namespace ClaudeZone.Core.Policy;

/// <summary>
/// Unified 9-state verification status shared across Home, Verification, Apps, and Reports (V1.1 Ch.10).
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum VerificationStatus
{
    Passed,              // 🟢 已通过
    Checking,            // 🔵 检查中
    PendingConfirmation, // 🟡 待确认
    RequiresRelogin,     // 🟠 需重新登录
    RequiresReboot,      // 🟠 需重启
    Failed,              // 🔴 未通过
    NotChecked,          // ⚪ 本次未检
    PreviouslyPassed,    // ⚪ 上次通过
    Unsupported          // ⚫ 不支持
}

public static class VerificationStatusLabels
{
    public static string ToChineseLabel(this VerificationStatus status) => status switch
    {
        VerificationStatus.Passed => "已通过",
        VerificationStatus.Checking => "检查中",
        VerificationStatus.PendingConfirmation => "待确认",
        VerificationStatus.RequiresRelogin => "需重新登录",
        VerificationStatus.RequiresReboot => "需重启",
        VerificationStatus.Failed => "未通过",
        VerificationStatus.NotChecked => "本次未检",
        VerificationStatus.PreviouslyPassed => "上次通过",
        VerificationStatus.Unsupported => "不支持",
        _ => "未知"
    };
}

public sealed record EvidenceBinding(
    string WorkAccountSid,
    int WindowsSessionId,
    string RouteId,
    string ExpectedExitIPv4,
    uint PhysicalNicIfIndex,
    string PolicyVersion,
    string EnvironmentVersion,
    string AppVersion);

public sealed record EvidenceCheckItem(
    string CategoryCode,
    string CheckId,
    string Title,
    VerificationStatus Status,
    string Summary,
    string Detail,
    DateTimeOffset CheckedUtc,
    DateTimeOffset? ExpiresUtc,
    string EvidenceSource = "unknown");

public sealed record UnifiedEvidenceSnapshot(
    string CandidateVersion,
    string CommitSha,
    long Epoch,
    EvidenceBinding? Binding,
    DateTimeOffset CapturedUtc,
    EvidenceCheckItem[] Items);

public sealed class WorkspaceEvidenceStore
{
    private readonly object _gate = new();
    private long _activeEpoch = 1;
    private EvidenceBinding? _binding;
    private readonly Dictionary<string, EvidenceCheckItem> _items = new(StringComparer.OrdinalIgnoreCase);

    public long ActiveEpoch
    {
        get { lock (_gate) return _activeEpoch; }
    }

    public EvidenceBinding? CurrentBinding
    {
        get { lock (_gate) return _binding; }
    }

    public void Invalidate()
    {
        lock (_gate)
        {
            _activeEpoch++;
            _binding = null;
            foreach (var (key, item) in _items.ToArray())
                if (item.Status == VerificationStatus.Passed)
                    _items[key] = item with { Status = VerificationStatus.PreviouslyPassed, Summary = "连接状态已改变，请刷新检查结果。" };
        }
    }

    /// <summary>
    /// Updates binding; if any binding field changed, advances epoch and invalidates prior Passed checks
    /// so stale async probe responses from an older route/policy can never overwrite current state.
    /// </summary>
    public long SetBinding(EvidenceBinding newBinding)
    {
        lock (_gate)
        {
            if (_binding == newBinding)
                return _activeEpoch;

            _binding = newBinding;
            _activeEpoch++;

            foreach (var key in _items.Keys.ToArray())
            {
                var old = _items[key];
                if (old.Status == VerificationStatus.Passed)
                {
                    _items[key] = old with
                    {
                        Status = VerificationStatus.PreviouslyPassed,
                        Summary = $"配置或环境已变更，旧结果已失效（原结果：{old.Summary}）"
                    };
                }
            }

            return _activeEpoch;
        }
    }

    /// <summary>
    /// Applies an async verification result ONLY if its captured epoch matches the active epoch.
    /// Returns false when a late/stale result is discarded.
    /// </summary>
    public bool TryRecordResult(long capturedEpoch, EvidenceCheckItem item)
    {
        lock (_gate)
        {
            if (capturedEpoch != _activeEpoch)
                return false;

            _items[item.CheckId] = item;
            return true;
        }
    }

    public IReadOnlyList<EvidenceCheckItem> Snapshot(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            var list = new List<EvidenceCheckItem>(_items.Count);
            foreach (var item in _items.Values.OrderBy(i => i.CategoryCode, StringComparer.Ordinal).ThenBy(i => i.CheckId, StringComparer.Ordinal))
            {
                if (item.Status == VerificationStatus.Passed && item.ExpiresUtc is { } exp && nowUtc >= exp)
                {
                    list.Add(item with
                    {
                        Status = VerificationStatus.PreviouslyPassed,
                        Summary = $"检验证据已过期，需补验（原结果：{item.Summary}）"
                    });
                }
                else
                {
                    list.Add(item);
                }
            }
            return list;
        }
    }

    public UnifiedEvidenceSnapshot CaptureUnifiedSnapshot(DateTimeOffset nowUtc)
    {
        lock (_gate)
        {
            var items = Snapshot(nowUtc).ToArray();
            return new UnifiedEvidenceSnapshot(
                BuildInfo.CandidateVersion,
                BuildInfo.CommitSha,
                _activeEpoch,
                _binding,
                nowUtc,
                items);
        }
    }
}
