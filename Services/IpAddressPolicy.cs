using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace CertRobo.Services;

/// <summary>Literal IP parsing and same-family CIDR matching. Never performs DNS lookups.</summary>
public static class IpAddressPolicy
{
    public static bool TryParseAddress(string? input, out IPAddress address)
    {
        address = IPAddress.None;
        string text = input?.Trim() ?? string.Empty;
        if (text.Length == 0 || text.Contains('%') || text.Contains('[') || text.Contains(']')
            || !IPAddress.TryParse(text, out IPAddress? parsed) || parsed.IsIPv4MappedToIPv6)
        {
            return false;
        }

        // IPAddress.TryParse also accepts legacy IPv4 forms such as 127.1, octal
        // and a single integer. Permissions accept only ordinary dotted decimal.
        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            string[] parts = text.Split('.');
            if (parts.Length != 4 || parts.Any(part => part.Length == 0
                || (part.Length > 1 && part[0] == '0')
                || part.Any(c => c < '0' || c > '9')))
            {
                return false;
            }
        }
        address = parsed;
        return true;
    }

    public static bool TryCanonicaliseNetwork(string? input, out string canonical)
    {
        canonical = string.Empty;
        string[] parts = (input?.Trim() ?? string.Empty).Split('/');
        if (parts.Length > 2 || !TryParseAddress(parts[0], out IPAddress network))
        {
            return false;
        }
        int bits = network.GetAddressBytes().Length * 8;
        int prefix = bits;
        if (parts.Length == 2 && (parts[1].Length == 0
            || parts[1].Any(c => c < '0' || c > '9')
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix)
            || prefix > bits))
        {
            return false;
        }
        byte[] bytes = network.GetAddressBytes();
        // Reject host bits rather than silently broadening a mistyped grant.
        for (int bit = prefix; bit < bits; bit++)
        {
            if ((bytes[bit / 8] & (1 << (7 - bit % 8))) != 0)
            {
                return false;
            }
        }
        canonical = network + "/" + prefix.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    public static bool Matches(string addressText, string networkText)
    {
        if (!TryParseAddress(addressText, out IPAddress address)
            || !TryCanonicaliseNetwork(networkText, out string canonical))
        {
            return false;
        }
        string[] parts = canonical.Split('/');
        IPAddress network = IPAddress.Parse(parts[0]);
        if (address.AddressFamily != network.AddressFamily)
        {
            return false;
        }
        int prefix = int.Parse(parts[1], CultureInfo.InvariantCulture);
        byte[] actual = address.GetAddressBytes();
        byte[] expected = network.GetAddressBytes();
        for (int bit = 0; bit < prefix; bit++)
        {
            int mask = 1 << (7 - bit % 8);
            if ((actual[bit / 8] & mask) != (expected[bit / 8] & mask))
            {
                return false;
            }
        }
        return true;
    }
}
