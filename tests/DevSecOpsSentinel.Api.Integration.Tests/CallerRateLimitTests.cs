using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using DevSecOpsSentinel.Api.Operational;
using DevSecOpsSentinel.Api.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DevSecOpsSentinel.Api.Integration.Tests;

/// <summary>
/// Who a request is counted against, and how much that caller may spend. Every case
/// sends the hostile input through the real pipeline, in Public mode, because that is
/// the mode in which an unidentified caller is served.
///
/// Each test builds its own host: budgets live as long as the host does.
/// </summary>
public sealed class CallerRateLimitTests
{
    private const string ValidApiKey =
        "rate-limit-key-1234567890-abcdefghijklmnopqrstuvwxyz";

    private const string Analyze = "/api/workflows/analyze";

    private const int MinuteLimit = 2;

    // ------------------------------------------------------------ API keys

    [Fact]
    public async Task Analyze_NewInvalidKeyOnEveryRequest_IsStillThrottled()
    {
        using BudgetFactory factory = new();
        using HttpClient client = factory.CreateClient();

        List<HttpStatusCode> observed = [];
        for (int attempt = 0; attempt < MinuteLimit + 1; attempt++)
        {
            observed.Add(await StatusOf(client, apiKey: $"made-up-key-{attempt}"));
        }

        Assert.Equal(
            [HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests],
            observed);
    }

    [Fact]
    public async Task Analyze_ValidKey_HasABudgetApartFromTheAnonymousCallersAtItsAddress()
    {
        using BudgetFactory factory = new();
        using HttpClient client = factory.CreateClient();
        await Exhaust(client);

        Assert.Equal(HttpStatusCode.OK, await StatusOf(client, apiKey: ValidApiKey));
    }

    // ------------------------------------------------------ Client address

    [Theory]
    [InlineData(null)]
    [InlineData("false")]
    [InlineData("true")]
    public async Task Analyze_BehindAnAppendingProxy_CountsTheLastForwardedEntry(
        string? hostSwitch)
    {
        // The proxy appends ip:port and the port differs per connection. Everything to
        // the left of that entry is the caller's invention.
        using BudgetFactory factory = new(trustForwardedFor: true, hostSwitch: hostSwitch);
        using HttpClient client = factory.CreateClient();

        List<HttpStatusCode> observed = [];
        for (int attempt = 0; attempt < MinuteLimit + 1; attempt++)
        {
            observed.Add(await StatusOf(
                client,
                $"198.51.100.{attempt}, 192.0.2.{attempt}, 203.0.113.7:{50000 + attempt}"));
        }

        Assert.Equal(
            [HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests],
            observed);

        Assert.Equal(HttpStatusCode.OK, await StatusOf(client, "203.0.113.8:50000"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("false")]
    [InlineData("true")]
    public async Task Analyze_ForwardedHeaderNotTrusted_IsIgnored(string? hostSwitch)
    {
        using BudgetFactory factory = new(hostSwitch: hostSwitch);
        using HttpClient client = factory.CreateClient();

        List<HttpStatusCode> observed = [];
        for (int attempt = 0; attempt < MinuteLimit + 1; attempt++)
        {
            observed.Add(await StatusOf(client, $"203.0.113.{attempt}"));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, observed[^1]);
    }

    [Fact]
    public async Task Analyze_ForwardedEntryIsNotAnAddress_CountsTheConnection()
    {
        using BudgetFactory factory = new(trustForwardedFor: true);
        using HttpClient client = factory.CreateClient();

        List<HttpStatusCode> observed = [];
        for (int attempt = 0; attempt < MinuteLimit + 1; attempt++)
        {
            observed.Add(await StatusOf(client, $"203.0.113.{attempt}, not-an-address-{attempt}"));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, observed[^1]);
    }

    [Fact]
    public async Task Analyze_IPv6Callers_AreCountedByTheirSlash64()
    {
        using BudgetFactory factory = new(trustForwardedFor: true);
        using HttpClient client = factory.CreateClient();

        Assert.Equal(HttpStatusCode.OK, await StatusOf(client, "2001:db8:1:2::1"));
        Assert.Equal(HttpStatusCode.OK, await StatusOf(client, "[2001:db8:1:2:ffff::2]:443"));
        Assert.Equal(
            HttpStatusCode.TooManyRequests,
            await StatusOf(client, "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:444"));

        Assert.Equal(HttpStatusCode.OK, await StatusOf(client, "2001:db8:1:3::1"));
    }

    // ------------------------------------------------------- Hourly budget

    [Fact]
    public async Task Analyze_MinuteRefusals_DoNotSpendTheHourAndRetryAfterIsTheTimeLeft()
    {
        ManualTime time = new();
        using BudgetFactory factory = new(hourLimit: MinuteLimit + 1, time: time);
        using HttpClient client = factory.CreateClient();
        await Exhaust(client);

        // Refused by the minute, several times over. None of these may count.
        time.Advance(TimeSpan.FromSeconds(20));
        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.Equal(40, await SecondsRefused(client));
        }

        // The hour still holds its third request, and only that one.
        time.Advance(TimeSpan.FromSeconds(40));
        Assert.Equal(HttpStatusCode.OK, await StatusOf(client));
        Assert.Equal(3540, await SecondsRefused(client));

        // A new minute does not help; the end of the hour does.
        time.Advance(TimeSpan.FromMinutes(30));
        Assert.Equal(1740, await SecondsRefused(client));

        time.Advance(TimeSpan.FromSeconds(1740));
        Assert.Equal(HttpStatusCode.OK, await StatusOf(client));
    }

    [Fact]
    public async Task WorkflowEndpoints_TogetherSpendOneHourlyBudget()
    {
        using BudgetFactory factory = new(minuteLimit: 100, hourLimit: 4);
        using HttpClient client = factory.CreateClient();

        foreach (string path in WorkflowPaths)
        {
            Assert.Equal(HttpStatusCode.OK, await StatusOf(client, path: path));
        }

        foreach (string path in WorkflowPaths)
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, await StatusOf(client, path: path));
        }
    }

    [Fact]
    public async Task Analyze_Refused_ExplainsItselfAsProblemDetails()
    {
        using BudgetFactory factory = new();
        using HttpClient client = factory.CreateClient();
        await Exhaust(client);

        using HttpResponseMessage response = await Send(client, null, null, Analyze);

        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        JsonElement problem = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains(
            "Try again in",
            problem.GetProperty("detail").GetString(),
            StringComparison.Ordinal);
    }

    [Fact]
    public void Defaults_AreAHundredAndTwentyAnHourAndNoTrustInTheHeader()
    {
        Assert.Equal(120, new OperationalOptions().WorkflowRequestLimitPerHour);
        Assert.False(new ApiSecurityOptions().TrustForwardedFor);
    }

    // ------------------------------------------------- Deeply nested YAML

    [Theory]
    [InlineData("/api/workflows/analyze")]
    [InlineData("/api/workflows/remediation")]
    [InlineData("/api/workflows/explain")]
    public async Task Post_YamlNestedPastTheParsersLimit_IsReportedAsInvalidYaml(string path)
    {
        using BudgetFactory factory = new();
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.PostAsJsonAsync(
            path,
            new
            {
                fileName = "build.yml",
                content = "on: push\njobs:\n  a: " + new string('[', 600)
            });

        Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
    }

    // ------------------------------------------------------------- Support

    private static readonly string[] WorkflowPaths =
    [
        Analyze,
        "/api/workflows/remediation",
        "/api/workflows/remediation/export/json",
        "/api/workflows/explain"
    ];

    private static async Task Exhaust(HttpClient client)
    {
        for (int attempt = 0; attempt < MinuteLimit; attempt++)
        {
            Assert.Equal(HttpStatusCode.OK, await StatusOf(client));
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, await StatusOf(client));
    }

    private static async Task<HttpStatusCode> StatusOf(
        HttpClient client,
        string? forwardedFor = null,
        string? apiKey = null,
        string path = Analyze)
    {
        using HttpResponseMessage response = await Send(client, forwardedFor, apiKey, path);
        return response.StatusCode;
    }

    private static async Task<double?> SecondsRefused(HttpClient client)
    {
        using HttpResponseMessage response = await Send(client, null, null, Analyze);
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        return response.Headers.RetryAfter?.Delta?.TotalSeconds;
    }

    private static async Task<HttpResponseMessage> Send(
        HttpClient client,
        string? forwardedFor,
        string? apiKey,
        string path)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, path)
        {
            Content = JsonContent.Create(new
            {
                fileName = "build.yml",
                content =
                    "name: Build\non:\n  push:\npermissions:\n  contents: read\n"
                    + "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
                    + "    timeout-minutes: 15\n"
            })
        };

        if (forwardedFor is not null)
        {
            request.Headers.TryAddWithoutValidation("X-Forwarded-For", forwardedFor);
        }

        if (apiKey is not null)
        {
            request.Headers.Add("X-API-Key", apiKey);
        }

        return await client.SendAsync(request);
    }

    private sealed class ManualTime : TimeProvider
    {
        private long _ticks = TimeSpan.TicksPerDay;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref _ticks);

        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
    }

    private sealed class BudgetFactory(
        int minuteLimit = MinuteLimit,
        int hourLimit = 1000,
        bool? trustForwardedFor = null,
        string? hostSwitch = null,
        TimeProvider? time = null) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");

            // The configuration key that ASPNETCORE_FORWARDEDHEADERS_ENABLED becomes.
            if (hostSwitch is not null)
            {
                builder.UseSetting("ForwardedHeaders_Enabled", hostSwitch);
            }

            builder.ConfigureAppConfiguration((_, configuration) =>
            {
                Dictionary<string, string?> settings = new()
                {
                    ["OpenAI:Mode"] = "Mock",
                    ["OpenAI:ApiKey"] = string.Empty,
                    ["GitHub:Enabled"] = "false",
                    ["GitHub:ResolveActionReferences"] = "false",
                    ["Security:Mode"] = "Public",
                    ["Security:ApiKey"] = ValidApiKey,
                    ["Operational:WorkflowRequestLimitPerMinute"] = $"{minuteLimit}",
                    ["Operational:WorkflowRequestLimitPerHour"] = $"{hourLimit}"
                };

                // Left out when null, so those cases run on the shipped default.
                if (trustForwardedFor is not null)
                {
                    settings["Security:TrustForwardedFor"] = $"{trustForwardedFor}";
                }

                configuration.AddInMemoryCollection(settings);
            });

            builder.ConfigureServices(services =>
            {
                // First, so the connection has an address before the framework's
                // forwarded-headers middleware runs, as it does on a real socket.
                services.Insert(
                    0,
                    ServiceDescriptor.Singleton<IStartupFilter, ProxyConnection>());

                if (time is not null)
                {
                    services.Replace(ServiceDescriptor.Singleton(time));
                }
            });
        }
    }

    /// <summary>
    /// The in-memory test server has no socket, so no remote address. This supplies the
    /// one address a deployed instance sees: the proxy's.
    /// </summary>
    private sealed class ProxyConnection : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) =>
            app =>
            {
                app.Use((context, continuation) =>
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.1");
                    return continuation(context);
                });
                next(app);
            };
    }
}
