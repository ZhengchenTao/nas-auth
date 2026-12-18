using System.Text.RegularExpressions;
using NasAuth.Data.Repositories;

namespace NasAuth.Services;

/// <summary>
/// 待批申请的批准 / 拒绝（外部认证设计 §5.4）。
/// 批准 = 绑现有用户 或 新建 user_id，外加按 aud 勾选的 user_resources 授权（全量 scope，
/// 细粒度 scope 收窄走用户管理页）。拒绝保留记录（防重复申请刷屏）。
/// 返回 null 表示成功，否则是给页面显示的错误文案。
/// </summary>
public class ApprovalService
{
    // 与 AccountEndpoints 的用户名约束同源：字母/数字/. _ -，1-32。
    private static readonly Regex UserIdPattern = new(@"^[a-zA-Z0-9._-]{1,32}$", RegexOptions.Compiled);
    private static readonly Regex InvalidUserIdChars = new(@"[^a-zA-Z0-9._-]+", RegexOptions.Compiled);
    private static readonly Regex DigitsOnly = new(@"^\d+$", RegexOptions.Compiled);

    private readonly ExternalIdentityRepository _identities;
    private readonly UserRepository _users;
    private readonly UserResourceRepository _userResources;
    private readonly ResourceCatalog _catalog;

    public ApprovalService(ExternalIdentityRepository identities, UserRepository users,
        UserResourceRepository userResources, ResourceCatalog catalog)
    {
        _identities = identities;
        _users = users;
        _userResources = userResources;
        _catalog = catalog;
    }

    /// <summary>
    /// 为待批申请生成可用的新建 user_id 建议值：优先取邮箱前缀，其次取可读 subject（跳过纯数字与 UUID）；
    /// 若候选已被占用或已注销则返回 null，交由管理员手填。
    /// </summary>
    public string? SuggestUserId(string? subject, string? email)
    {
        foreach (var raw in CandidateUserIds(subject, email))
        {
            var candidate = SanitizeUserId(raw);
            if (candidate is null) continue;
            if (_users.GetById(candidate) is null && _users.GetByUsername(candidate) is null && !_users.IsRetiredId(candidate))
                return candidate;
        }
        return null;
    }

    private static IEnumerable<string> CandidateUserIds(string? subject, string? email)
    {
        if (!string.IsNullOrWhiteSpace(email))
        {
            var trimmed = email.Trim();
            var at = trimmed.IndexOf('@');
            if (at > 0)
                yield return trimmed[..at];
        }
        if (!string.IsNullOrWhiteSpace(subject))
        {
            var trimmed = subject.Trim();
            if (!DigitsOnly.IsMatch(trimmed) && !Guid.TryParse(trimmed, out _))
                yield return trimmed;
        }
    }

    private static string? SanitizeUserId(string raw)
    {
        var trimmed = raw.Trim();
        if (string.IsNullOrEmpty(trimmed)) return null;
        var normalized = UserIdPattern.IsMatch(trimmed)
            ? trimmed
            : InvalidUserIdChars.Replace(trimmed, "-").Trim('.', '_', '-');
        if (normalized.Length > 32)
            normalized = normalized[..32].TrimEnd('.', '_', '-');
        return UserIdPattern.IsMatch(normalized) ? normalized : null;
    }

    /// <summary>批准并绑定到现有用户。</summary>
    public string? ApproveBindExisting(string provider, string subject, string userId, IReadOnlyList<string> grantAuds)
    {
        if (_users.GetById(userId) is null)
            return $"User {userId} does not exist";
        return ApproveCore(provider, subject, userId, grantAuds);
    }

    /// <summary>
    /// 批准并新建用户。新用户没有可用密码（置随机不可知 hash）：
    /// 它的登录通道就是这条外部身份，密码兜底只属于管理员（设计 §十）。
    /// </summary>
    public string? ApproveCreateUser(string provider, string subject, string newUserId, IReadOnlyList<string> grantAuds)
    {
        if (!UserIdPattern.IsMatch(newUserId))
            return "User id may only contain letters, digits, . _ -, length 1-32";
        if (_users.GetByUsername(newUserId) is not null)
            return $"User {newUserId} already exists";
        if (_users.IsRetiredId(newUserId))
            return $"User id {newUserId} belonged to a deleted user and can't be reused";

        // 随机密码、不落任何人之手 → 密码登录对该用户事实禁用，不设强制改密
        _users.Create(newUserId, newUserId, PasswordHasher.UnusableHash(), mustChangePassword: false);

        var err = ApproveCore(provider, subject, newUserId, grantAuds);
        if (err is not null)
        {
            // 审批没成立（身份已不是 pending 等），回滚刚建的空用户；它从没对外用过，不登记为删过的 id
            _users.Delete(newUserId, retireId: false);
            return err;
        }
        return null;
    }

    public string? Reject(string provider, string subject)
    {
        return _identities.Reject(provider, subject)
            ? null
            : "Request is no longer pending";
    }

    private string? ApproveCore(string provider, string subject, string userId, IReadOnlyList<string> grantAuds)
    {
        if (!_identities.Approve(provider, subject, userId))
            return "Request is no longer pending";

        // §十九：用申请时缓存的外部账号名字 / 头像给用户补空（新建用户的昵称就是这么来的）
        if (_identities.Get(provider, subject) is { } identity)
            _users.FillProfileIfEmpty(userId, identity.display_name, identity.avatar);

        var isAdmin = _users.GetById(userId)?.is_admin > 0;
        foreach (var aud in grantAuds)
        {
            var resource = _catalog.FindByAud(aud);
            if (resource is null) continue; // 不认识的 aud 静默跳过（表单被篡改/资源下线）
            if (!resource.AllowsUser(isAdmin)) continue; // admin_only 不授给非管理员（审批页本就不列，这里防表单篡改）
            _userResources.Upsert(userId, aud, string.Join(' ', resource.Scopes));
        }
        return null;
    }
}
