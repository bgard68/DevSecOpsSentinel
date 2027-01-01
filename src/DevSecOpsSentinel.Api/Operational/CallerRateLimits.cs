using System.Globalization;
using System.Threading.RateLimiting;
using DevSecOpsSentinel.Api.Security;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace DevSecOpsSentinel.Api.Operational;

/// <summary>
/// The rate-limit policies, who each request is counted against, and what a refused
/// caller is told.
/// </summary>
public static class CallerRateLimits
{
    public static IServiceCollection AddCallerRateLimits(this IServiceCollection services)
    {
        /*
         * ClientAddress is the one reader of X-Forwarded-For. A host that sets
         * ASPNETCORE_FORWARDEDHEADERS_ENABLED makes the framework insert its own middleware
         * ahead of everything here, and that one consumes the entry the proxy appended, leaving
         * a caller-written entry last. So it is told to leave that header alone. Whatever else
         * the switch enables, such as X-Forwarded-Proto, is unaffected.
         */
        services.PostConfigure<ForwardedHeadersOptions>(options =>
            options.ForwardedHeaders &= ~ForwardedHeaders.XForwardedFor);

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode =
                StatusCodes.Status429TooManyRequests;

            options.OnRejected = WriteRejectionAsync;

            // Both budgets are read from the request's own service provider rather than
            // captured here. Reading them during startup froze the limit at whatever the
            // base configuration said, so the documented setting could not actually be
            // changed by a host that supplies configuration later.
            options.AddPolicy(
                "github-read",
                httpContext => CreatePartition(
                    httpContext,
                    operational =>
                    [
                        new(operational.GitHubReadLimitPerMinute, TimeSpan.FromMinutes(1))
                    ]));

            options.AddPolicy(
                "workflow-analysis",
                httpContext => CreatePartition(
                    httpContext,
                    operational =>
                    [
                        new(
                            Math.Max(1, operational.WorkflowRequestLimitPerMinute),
                            TimeSpan.FromMinutes(1)),
                        new(
                            Math.Max(1, operational.WorkflowRequestLimitPerHour),
                            TimeSpan.FromHours(1))
                    ]));
        });

        return services;
    }

    private static RateLimitPartition<string> CreatePartition(
        HttpContext httpContext,
        Func<OperationalOptions, RequestBudget[]> selectBudgets)
    {
        IServiceProvider services = httpContext.RequestServices;

        OperationalOptions operational = services
            .GetRequiredService<IOptionsMonitor<OperationalOptions>>()
            .CurrentValue;

        return RateLimitPartition.Get(
            GetRateLimitPartitionKey(httpContext),
            _ => new RequestBudgetLimiter(
                services.GetRequiredService<TimeProvider>(),
                selectBudgets(operational)));
    }

    private static string GetRateLimitPartitionKey(HttpContext context)
    {
        // Only a key the authentication middleware accepted identifies a caller. In Public
        // mode a request with a wrong key is still served, so partitioning by whatever was
        // sent gave every made-up key a budget of its own. There is one configured key, so
        // there is one key partition.
        if (context.RequestServices
            .GetRequiredService<CallerAuthentication>()
            .HasValidApiKey)
        {
            return "key";
        }

        bool trustForwardedFor = context.RequestServices
            .GetRequiredService<IOptionsMonitor<ApiSecurityOptions>>()
            .CurrentValue
            .TrustForwardedFor;

        return $"ip:{ClientAddress.PartitionKey(context, trustForwardedFor)}";
    }

    private static async ValueTask WriteRejectionAsync(
        OnRejectedContext context,
        CancellationToken cancellationToken)
    {
        string detail = "The request budget for this caller is spent.";

        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out TimeSpan retryAfter))
        {
            // Rounded up: a client returning a fraction early would be refused again.
            int seconds = (int)Math.Ceiling(retryAfter.TotalSeconds);

            context.HttpContext.Response.Headers.RetryAfter =
                seconds.ToString(CultureInfo.InvariantCulture);

            // Repeated in the body because the web client shows the detail, and a browser
            // does not expose Retry-After to a cross-origin page.
            detail += seconds > 60
                ? $" Try again in {(seconds + 59) / 60} minutes."
                : $" Try again in {seconds} seconds.";
        }

        await Results
            .Problem(
                title: "Too many requests",
                detail: detail,
                statusCode: StatusCodes.Status429TooManyRequests)
            .ExecuteAsync(context.HttpContext);
    }
}
