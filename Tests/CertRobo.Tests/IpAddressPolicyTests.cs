using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertRobo.Services;

namespace CertRobo.Tests;

public class IpAddressPolicyTests
{
    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("2001:db8::1")]
    public void CsrGenerator_UsesTypedIpSans_WithIpCommonName(string commonName)
    {
        CryptoFactory crypto = new();
        string csr = crypto.CSRGen(crypto.KeyGen(256), commonName,
            ["device.example.com", "192.0.2.1", "2001:db8::1"],
            "US", "Washington", "Redmond", "Example", "IT", "");

        var result = IssuancePolicyService.ParseAndValidateCsr(csr);
        Assert.True(result.IsValid, result.ErrorMessage);
        Assert.Equal(commonName, result.Result!.CommonName);
        Assert.Equal(new[] { "device.example.com" }, result.Result.CanonicalDnsIdentities);
        Assert.Equal(new[] { "192.0.2.1", "2001:db8::1" }, result.Result.CanonicalIpIdentities);
    }

    [Theory]
    [InlineData("192.0.2.0/24", "192.0.2.0", true)]
    [InlineData("192.0.2.0/24", "192.0.2.255", true)]
    [InlineData("192.0.2.0/24", "192.0.3.0", false)]
    [InlineData("192.0.2.128/25", "192.0.2.127", false)]
    [InlineData("192.0.2.128/25", "192.0.2.128", true)]
    [InlineData("192.0.2.7", "192.0.2.8", false)]
    [InlineData("192.0.2.7/32", "192.0.2.7", true)]
    [InlineData("0.0.0.0/0", "255.255.255.255", true)]
    [InlineData("0.0.0.0/0", "::1", false)]
    [InlineData("::/0", "2001:db8::1", true)]
    [InlineData("::/0", "192.0.2.1", false)]
    [InlineData("2001:DB8::/32", "2001:db8:ffff::1", true)]
    [InlineData("2001:db8::/127", "2001:db8::1", true)]
    [InlineData("2001:db8::/127", "2001:db8::2", false)]
    [InlineData("2001:db8::1/128", "2001:0db8:0:0:0:0:0:1", true)]
    [InlineData("::/0", "::ffff:192.0.2.1", false)]
    public void CidrMatching_UsesAddressBitsAndFamily(string network, string address, bool expected)
        => Assert.Equal(expected, IpAddressPolicy.Matches(address, network));

    [Theory]
    [InlineData("127.1")]
    [InlineData("2130706433")]
    [InlineData("0177.0.0.1")]
    [InlineData("0x7f000001")]
    [InlineData("[2001:db8::1]")]
    [InlineData("fe80::1%3")]
    [InlineData("::ffff:192.0.2.1")]
    [InlineData("192.0.2.1:443")]
    [InlineData("example.com")]
    public void NonCanonicalOrAmbiguousAddressForms_AreRejected(string text)
        => Assert.False(IpAddressPolicy.TryParseAddress(text, out _));

    [Theory]
    [InlineData("192.0.2.1/24")]
    [InlineData("2001:db8::1/64")]
    [InlineData("192.0.2.0/33")]
    [InlineData("::/129")]
    [InlineData("::/-1")]
    [InlineData("::/+1")]
    [InlineData("::/ 1")]
    [InlineData("::/0/0")]
    [InlineData("*")]
    public void InvalidNetworks_AreRejectedRatherThanBroadened(string text)
        => Assert.False(IpAddressPolicy.TryCanonicaliseNetwork(text, out _));

    [Theory]
    [InlineData("192.0.2.1", "192.0.2.1/32")]
    [InlineData("2001:0DB8:0:0:0:0:0:1", "2001:db8::1/128")]
    public void ExactAddresses_BecomeHostPrefixes(string text, string expected)
    {
        Assert.True(IpAddressPolicy.TryCanonicaliseNetwork(text, out string canonical));
        Assert.Equal(expected, canonical);
    }

    internal static string CreateCsr(ECDsa key, string cn, params string[] identities)
    {
        CertificateRequest request = new("CN=" + cn + ",O=Example,C=US", key, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder sans = new();
        foreach (string identity in identities)
        {
            if (IPAddress.TryParse(identity, out IPAddress? ip)) sans.AddIpAddress(ip);
            else sans.AddDnsName(identity);
        }
        if (identities.Length > 0) request.CertificateExtensions.Add(sans.Build());
        return request.CreateSigningRequestPem();
    }

    [Fact]
    public void ApplianceLabel_IsPreserved_WhileSanIdentitiesRemainTyped()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (ok, error, request) = IssuancePolicyService.ParseAndValidateCsr(
            CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.1", "2001:db8::1", "192.0.2.1"));
        Assert.True(ok, error);
        Assert.Equal("Web server-device", request!.CommonName);
        Assert.Equal(new[] { "device.example.com" }, request.CanonicalDnsIdentities);
        Assert.Equal(new[] { "192.0.2.1", "2001:db8::1" }, request.CanonicalIpIdentities);
    }

    [Fact]
    public void LabelWithoutIdentities_IsRejected_AndTamperedSignatureStillFails()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.False(IssuancePolicyService.ParseAndValidateCsr(CreateCsr(key, "Web server-device")).IsValid);
        string csr = CreateCsr(key, "Web server-device", "192.0.2.1");
        byte[] der = Convert.FromBase64String(string.Concat(csr.Split('\n').Where(l => !l.StartsWith("-----"))));
        der[^1] ^= 1;
        var result = IssuancePolicyService.ParseAndValidateCsr(PemEncoding.WriteString("CERTIFICATE REQUEST", der));
        Assert.False(result.IsValid);
        Assert.Contains("signature", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(8)]
    [InlineData(17)]
    public void MalformedIpSanOctetLengths_AreRejected(int length)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=device.example.com", key, HashAlgorithmName.SHA256);
        // DER SEQUENCE containing context-specific iPAddress [7].
        byte[] san = new byte[length + 4];
        san[0] = 0x30; san[1] = (byte)(length + 2); san[2] = 0x87; san[3] = (byte)length;
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", san, false));
        Assert.False(IssuancePolicyService.ParseAndValidateCsr(request.CreateSigningRequestPem()).IsValid);
    }
    [Fact]
    public void ApplianceCsrVersionTwo_IsVerifiedWithoutRewritingSignedBytes()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string csr = CreateCsr(key, "Web server-device", "device.example.com", "192.0.2.1");
        byte[] der = Convert.FromBase64String(string.Concat(csr.Split('\n').Where(l => !l.StartsWith("-----"))));
        var sequence = Org.BouncyCastle.Asn1.Asn1Sequence.GetInstance(der);
        var info = Org.BouncyCastle.Asn1.Asn1Sequence.GetInstance(sequence[0]).ToArray();
        info[0] = new Org.BouncyCastle.Asn1.DerInteger(2);
        var signedInfo = new Org.BouncyCastle.Asn1.DerSequence(info);
        byte[] signature = key.SignData(signedInfo.GetDerEncoded(), HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
        var applianceRequest = new Org.BouncyCastle.Asn1.DerSequence(signedInfo, sequence[1],
            new Org.BouncyCastle.Asn1.DerBitString(signature));
        var result = IssuancePolicyService.ParseAndValidateCsr(
            PemEncoding.WriteString("CERTIFICATE REQUEST", applianceRequest.GetDerEncoded()));
        Assert.True(result.IsValid, result.ErrorMessage);
    }

    [Theory]
    [InlineData("127.1")]
    [InlineData("::ffff:192.0.2.1")]
    public void UnsupportedIpCn_CannotBecomeADescriptiveLabel(string cn)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.False(IssuancePolicyService.ParseAndValidateCsr(CreateCsr(key, cn, "device.example.com")).IsValid);
    }

}
