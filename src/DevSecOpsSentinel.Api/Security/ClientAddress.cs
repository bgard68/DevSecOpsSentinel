using System.Net;
using System.Net.Sockets;

namespace DevSecOpsSentinel.Api.Security;

/// <summary>
/// The address an anonymous caller is counted under, and the only code in this
/// application that reads X-Forwarded-For.
///
/// One reader matters. The framework's own forwarded-headers middleware, which a
/// host can switch on with ASPNETCORE_FORWARDEDHEADERS_ENABLED, removes the entry
/// it consumes. A second reader taking "the last entry" afterwards would be handed
/// the one before it, which the caller wrote. CallerRateLimits therefore takes
/// this header away from that middleware.
/// </summary>
public static class ClientAddress
{
    private const string ForwardedForHeader = "X-Forwarded-For";

    /// <summary>A caller is usually allocated a whole /64, so that is one caller.</summary>
    private const int IPv6PrefixBytes = 8;

    /// <summary>The key a caller's request budget is kept under.</summary>
    /// <param name="context">The request.</param>
    /// <param name="trustForwardedFor">
    /// Whether a proxy that appends the real client is known to be in front. Without
    /// one the header is whatever the caller typed.
    /// </param>
    public static string PartitionKey(HttpContext context, bool trustForwardedFor)
    {
        // An unreadable entry falls back to the connection: the proxy's own address,
        // one shared bucket. That is the strict direction to fail in.
        IPAddress? address =
            (trustForwardedFor ? LastForwardedFor(context.Request) : null)
            ?? context.Connection.RemoteIpAddress;

        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? $"{Convert.ToHexString(address.GetAddressBytes(), 0, IPv6PrefixBytes)}/64"
            : address.ToString();
    }

    private static IPAddress? LastForwardedFor(HttpRequest request)
    {
        // Only the last entry was written by the proxy. Everything to its left
        // arrived from the caller.
        string lastLine = request.Headers[ForwardedForHeader].LastOrDefault() ?? string.Empty;
        string lastEntry = lastLine[(lastLine.LastIndexOf(',') + 1)..].Trim();

        // Accepts an address with or without a port, IPv6 in brackets included.
        return IPEndPoint.TryParse(lastEntry, out IPEndPoint? endpoint)
            ? endpoint.Address
            : null;
    }
}
