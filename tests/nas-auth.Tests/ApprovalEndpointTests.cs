using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using NasAuth.Data.Repositories;
using NasAuth.Services;
using Xunit;

namespace NasAuth.Tests;

/// <summary>
/// 待批申请 HTTP 端点契约：显式 mode=create / mode=bind 分发，以及未传 mode 时双填互斥校验。
/// </summary>
public class ApprovalEndpointTests : IClassFixture<NasAuthAppFactory>
{
    private readonly NasAuthAppFactory _app;

    public ApprovalEndpointTests(NasAuthAppFactory app) => _app = app;

    private static FormUrlEncodedContent Form(params (string K, string V)[] kv) =>
        new(kv.Select(p => new KeyValuePair<string, string>(p.K, p.V)));

    private async Task<(HttpClient Client, string Token)> AdminOnApprovals()
    {
        var c = _app.Client();
        var login = await c.PostAsync("/login", Form(
            ("username", NasAuthAppFactory.AdminUser),
            ("password", NasAuthAppFactory.AdminPassword),
            ("return_url", "/admin/approvals")));
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);

        var html = await c.GetStringAsync("/admin/approvals");
        var m = Regex.Match(html, "<meta name='csrf-token' content='([^']+)'>");
        Assert.True(m.Success);
        return (c, WebUtility.HtmlDecode(m.Groups[1].Value));
    }

    private async Task<HttpResponseMessage> PostApprove(HttpClient c, string token, params (string K, string V)[] fields)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/admin/approvals/approve") { Content = Form(fields) };
        req.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "same-origin");
        req.Headers.TryAddWithoutValidation(AntiforgeryGuard.HeaderName, token);
        return await c.SendAsync(req);
    }

    [Fact]
    public async Task ApprovalsPage_PrefillsSuggestedUserId_InCreateMode()
    {
        var sub = "snda-suggest-" + Guid.NewGuid().ToString("N")[..6];
        using (var scope = _app.Services.CreateScope())
            scope.ServiceProvider.GetRequiredService<ExternalIdentityRepository>()
                .InsertPending("uam", sub, null, "Test User");

        var (c, _) = await AdminOnApprovals();
        var html = await c.GetStringAsync("/admin/approvals");
        Assert.Contains("name='mode' value='create' checked", html);
        Assert.Contains($"name='new_user' value='{sub}'", html);
    }

    [Fact]
    public async Task Approve_ModeCreate_CreatesUser_AndIgnoresStrayExistingUser()
    {
        var sub = "create-" + Guid.NewGuid().ToString("N")[..6];
        var newId = "u-" + Guid.NewGuid().ToString("N")[..6];
        using (var scope = _app.Services.CreateScope())
            scope.ServiceProvider.GetRequiredService<ExternalIdentityRepository>()
                .InsertPending("uam", sub, null, "New Person");

        var (c, token) = await AdminOnApprovals();
        GroupApplication firstApp;
        using (var appScope = _app.Services.CreateScope())
            firstApp = appScope.ServiceProvider.GetRequiredService<AccessGroupService>().Applications().First();
        var res = await PostApprove(c, token,
            ("provider", "uam"),
            ("subject", sub),
            ("mode", "create"),
            ("new_user", newId),
            ("existing_user", NasAuthAppFactory.AdminUser),
            ("grant_app", firstApp.Key));

        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.Contains("notice=", res.Headers.Location!.OriginalString);
        using var verify = _app.Services.CreateScope();
        var id = verify.ServiceProvider.GetRequiredService<ExternalIdentityRepository>().Get("uam", sub)!;
        Assert.Equal("active", id.status);
        Assert.Equal(newId, id.user_id);
        Assert.NotNull(verify.ServiceProvider.GetRequiredService<UserRepository>().GetById(newId));
        var grantedAuds = verify.ServiceProvider.GetRequiredService<UserResourceRepository>()
            .ListByUser(newId).Select(r => r.aud).ToHashSet(StringComparer.Ordinal);
        foreach (var aud in firstApp.Grants.Keys)
            Assert.Contains(aud, grantedAuds);
    }

    [Fact]
    public async Task Approve_ModeBind_BindsExisting_AndIgnoresStrayNewUser()
    {
        var sub = "bind-" + Guid.NewGuid().ToString("N")[..6];
        var strayNewId = "stray-" + Guid.NewGuid().ToString("N")[..6];
        using (var scope = _app.Services.CreateScope())
            scope.ServiceProvider.GetRequiredService<ExternalIdentityRepository>()
                .InsertPending("uam", sub, null, "Existing Person");

        var (c, token) = await AdminOnApprovals();
        var res = await PostApprove(c, token,
            ("provider", "uam"),
            ("subject", sub),
            ("mode", "bind"),
            ("existing_user", NasAuthAppFactory.AdminUser),
            ("new_user", strayNewId));

        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.Contains("notice=", res.Headers.Location!.OriginalString);
        using var verify = _app.Services.CreateScope();
        var id = verify.ServiceProvider.GetRequiredService<ExternalIdentityRepository>().Get("uam", sub)!;
        Assert.Equal("active", id.status);
        Assert.Equal(NasAuthAppFactory.AdminUser, id.user_id);
        Assert.Null(verify.ServiceProvider.GetRequiredService<UserRepository>().GetById(strayNewId));
    }

    [Fact]
    public async Task Approve_LegacyWithoutMode_RejectsBothFilled()
    {
        var sub = "both-" + Guid.NewGuid().ToString("N")[..6];
        using (var scope = _app.Services.CreateScope())
            scope.ServiceProvider.GetRequiredService<ExternalIdentityRepository>()
                .InsertPending("uam", sub, null, "Ambiguous");

        var (c, token) = await AdminOnApprovals();
        var res = await PostApprove(c, token,
            ("provider", "uam"),
            ("subject", sub),
            ("existing_user", NasAuthAppFactory.AdminUser),
            ("new_user", "new-" + Guid.NewGuid().ToString("N")[..6]));

        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.Contains("error=", res.Headers.Location!.OriginalString);
        using var verify = _app.Services.CreateScope();
        var id = verify.ServiceProvider.GetRequiredService<ExternalIdentityRepository>().Get("uam", sub)!;
        Assert.Equal("pending", id.status);
    }
}
