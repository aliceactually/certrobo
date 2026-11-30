using CertRobo.Data;
using CertRobo.Models;
using CertRobo.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CertRobo.Tests;

public partial class StandaloneCaAndIdentityTests
{
    [Fact]
    public async Task IpPermissions_RequireEveryIdentity_AndRespectRoleAndProfileScopes()
    {
        using var scope = _serviceProvider.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<AccountManagementService>();
        var policy = scope.ServiceProvider.GetRequiredService<IssuancePolicyService>();
        var (_, _, user) = await accounts.CreateUserAsync("issuer", "IssuerSecret1234", null, [AppRoles.Issuer], ["*"]);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string csr = IpAddressPolicyTests.CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.1", "2001:db8::1");
        Assert.False((await policy.EvaluateCsrRequestAsync(user!.Id, csr)).IsAllowed); // DNS * is insufficient.
        var (ok, err) = await accounts.AddDomainPermissionAsync("User", user.Id, "192.0.2.0/24", identityType: PermissionIdentityTypes.Ip);
        Assert.True(ok, err);
        Assert.False((await policy.EvaluateCsrRequestAsync(user.Id, csr)).IsAllowed); // Missing IPv6.
        string otherProfile = CertificateProfiles.All.Values.First(p => p.KeyBits == 384).ProfileId;
        (ok, err) = await accounts.AddDomainPermissionAsync("Role", AppRoles.Issuer, "2001:db8::/32", otherProfile, identityType: PermissionIdentityTypes.Ip);
        Assert.True(ok, err);
        Assert.False((await policy.EvaluateCsrRequestAsync(user.Id, csr)).IsAllowed); // Wrong profile.
        (ok, err) = await accounts.AddDomainPermissionAsync("Role", AppRoles.Issuer, "2001:db8::/32", identityType: PermissionIdentityTypes.Ip);
        Assert.True(ok, err);
        Assert.True((await policy.EvaluateCsrRequestAsync(user.Id, csr)).IsAllowed);
        Assert.Single((await accounts.ListUsersAsync()).Single().RolePermissions.Where(p => p.AllowedProfileId == "*"));
        string extraIp = IpAddressPolicyTests.CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.1", "2001:db8::1", "169.254.0.1");
        var denied = await policy.EvaluateCsrRequestAsync(user.Id, extraIp);
        Assert.False(denied.IsAllowed);
        Assert.Contains("169.254.0.1", denied.DenialReason);
        Assert.False((await accounts.AddDomainPermissionAsync("User", user.Id, "192.0.2.0/24")).Succeeded);
        Assert.False((await accounts.AddDomainPermissionAsync("User", user.Id, "*", identityType: PermissionIdentityTypes.Ip)).Succeeded);
        Assert.False((await accounts.AddDomainPermissionAsync("Role", "missing-role", "::/0", identityType: PermissionIdentityTypes.Ip)).Succeeded);
    }

    [Fact]
    public async Task MixedSanIssuance_EncodesIpSan_RecordsAllNames_AndRecoversOnlyMatchingIdentities()
    {
        using var scope = _serviceProvider.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<AccountManagementService>();
        var ca = scope.ServiceProvider.GetRequiredService<CertificateAuthorityService>();
        var (_, _, admin) = await accounts.BootstrapFirstAdminAsync("admin", "AdminSecret1234", null, "*.example.com");
        await accounts.AddDomainPermissionAsync("User", admin!.Id, "192.0.2.0/24", identityType: PermissionIdentityTypes.Ip);
        await accounts.AddDomainPermissionAsync("User", admin.Id, "2001:db8::/32", identityType: PermissionIdentityTypes.Ip);
        await ca.CreateSelfSignedOrIntermediateCaAsync("Example Root", "root.example.com", "US", "Washington", "Redmond",
            "Example", "PKI", CertificateKeyFamily.Ecdsa, 384, 3650, "CaPassphrase!1234");
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string csr = IpAddressPolicyTests.CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.1", "2001:db8::1");
        var first = await ca.IssueCertificateFromCsrAsync(admin.Id, csr, recoverExistingForSameCsr: true);
        Assert.True(first.Succeeded, first.ErrorMessage);
        using X509Certificate2 certificate = X509Certificate2.CreateFromPem(first.CertificatePem!);
        var sans = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(new[] { "device.example.com" }, sans.EnumerateDnsNames());
        Assert.Equal(new[] { "192.0.2.1", "2001:db8::1" }, sans.EnumerateIPAddresses().Select(ip => ip.ToString()));
        Assert.Equal("device.example.com,192.0.2.1,2001:db8::1", first.Record!.SubjectAlternativeNamesCsv);
        var repeat = await ca.IssueCertificateFromCsrAsync(admin.Id, csr, recoverExistingForSameCsr: true);
        Assert.True(repeat.Succeeded, repeat.ErrorMessage);
        Assert.Equal(first.Record.SerialNumberHex, repeat.Record!.SerialNumberHex);
        string changed = IpAddressPolicyTests.CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.2", "2001:db8::1");
        var second = await ca.IssueCertificateFromCsrAsync(admin.Id, changed, recoverExistingForSameCsr: true);
        Assert.True(second.Succeeded, second.ErrorMessage);
        Assert.NotEqual(first.Record.SerialNumberHex, second.Record!.SerialNumberHex);
    }

    [Fact]
    public async Task LegacyPermissionSchema_UpgradesIdempotently_WithoutExpandingDnsWildcard()
    {
        using var scope = _serviceProvider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertRoboDbContext>();
        db.DomainPermissionRules.Add(new DomainPermissionRule { SubjectType = "Role", SubjectValue = AppRoles.Issuer, DomainPattern = "*" });
        await db.SaveChangesAsync();
        await db.Database.ExecuteSqlRawAsync("ALTER TABLE \"DomainPermissionRules\" DROP COLUMN \"IdentityType\"");
        await db.EnsureSchemaUpgradedAsync();
        await db.EnsureSchemaUpgradedAsync();
        db.ChangeTracker.Clear();
        var grant = await db.DomainPermissionRules.SingleAsync();
        Assert.Equal(PermissionIdentityTypes.Dns, grant.IdentityType);
        Assert.Equal("*", grant.DomainPattern);
    }
}
