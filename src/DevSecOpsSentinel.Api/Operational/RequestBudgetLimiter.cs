using System.Diagnostics.CodeAnalysis;
using System.Threading.RateLimiting;

namespace DevSecOpsSentinel.Api.Operational;

public readonly record struct RequestBudget(int PermitLimit, TimeSpan Window);

/// <summary>
/// One caller's request budgets, such as thirty a minute and a hundred and twenty an
/// hour, spent together or not at all.
///
/// Two things the framework's fixed-window limiter does not do are the reason this
/// exists. A request refused by one window must not be charged to another, or a caller
/// retrying against the minute limit would burn the hour. And the framework reports the
/// full window length as Retry-After however much of it has passed: measured as 30
/// seconds throughout a 30-second window. That is tolerable for a minute and wrong by
/// most of an hour for an hourly budget.
/// </summary>
public sealed class RequestBudgetLimiter : RateLimiter
{
    private readonly Lock _lock = new();
    private readonly TimeProvider _time;
    private readonly BudgetWindow[] _windows;
    private long _lastActive;
    private long _successful;
    private long _failed;

    public RequestBudgetLimiter(TimeProvider time, params RequestBudget[] budgets)
    {
        _time = time;
        _windows = [.. budgets.Select(budget => new BudgetWindow(budget))];
        _lastActive = time.GetTimestamp();
    }

    /// <summary>
    /// Null while any window still holds a count. The partitioned limiter discards a
    /// limiter that reports itself idle, and discarding one early would hand the caller
    /// a fresh budget.
    /// </summary>
    public override TimeSpan? IdleDuration
    {
        get
        {
            lock (_lock)
            {
                long now = _time.GetTimestamp();
                return _windows.Any(window => window.UsedAt(now, _time) > 0)
                    ? null
                    : _time.GetElapsedTime(_lastActive, now);
            }
        }
    }

    public override RateLimiterStatistics GetStatistics()
    {
        lock (_lock)
        {
            long now = _time.GetTimestamp();
            return new RateLimiterStatistics
            {
                CurrentAvailablePermits = _windows.Min(window =>
                    window.Budget.PermitLimit - window.UsedAt(now, _time)),
                CurrentQueuedCount = 0,
                TotalSuccessfulLeases = _successful,
                TotalFailedLeases = _failed
            };
        }
    }

    protected override RateLimitLease AttemptAcquireCore(int permitCount)
    {
        lock (_lock)
        {
            long now = _time.GetTimestamp();
            TimeSpan retryAfter = TimeSpan.Zero;

            foreach (BudgetWindow window in _windows)
            {
                if (window.UsedAt(now, _time) + permitCount > window.Budget.PermitLimit &&
                    window.RemainingAt(now, _time) is TimeSpan remaining &&
                    remaining > retryAfter)
                {
                    retryAfter = remaining;
                }
            }

            if (retryAfter > TimeSpan.Zero)
            {
                _failed++;
                return new Lease(retryAfter);
            }

            foreach (BudgetWindow window in _windows)
            {
                window.Spend(permitCount, now, _time);
            }

            _lastActive = now;
            _successful++;
            return Lease.Granted;
        }
    }

    /// <summary>Nothing queues: a caller over budget is told when to come back.</summary>
    protected override ValueTask<RateLimitLease> AcquireAsyncCore(
        int permitCount,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult(AttemptAcquireCore(permitCount));

    /// <summary>A fixed window that opens with the first request counted in it.</summary>
    private sealed class BudgetWindow(RequestBudget budget)
    {
        private long _opened;
        private int _used;

        public RequestBudget Budget { get; } = budget;

        public int UsedAt(long now, TimeProvider time) =>
            time.GetElapsedTime(_opened, now) < Budget.Window ? _used : 0;

        public TimeSpan RemainingAt(long now, TimeProvider time) =>
            UsedAt(now, time) == 0
                ? Budget.Window
                : Budget.Window - time.GetElapsedTime(_opened, now);

        public void Spend(int permitCount, long now, TimeProvider time)
        {
            int used = UsedAt(now, time);
            if (used == 0)
            {
                _opened = now;
            }

            _used = used + permitCount;
        }
    }

    private sealed class Lease(TimeSpan? retryAfter) : RateLimitLease
    {
        public static readonly Lease Granted = new(null);

        public override bool IsAcquired => retryAfter is null;

        public override IEnumerable<string> MetadataNames =>
            retryAfter is null ? [] : [MetadataName.RetryAfter.Name];

        public override bool TryGetMetadata(
            string metadataName,
            [NotNullWhen(true)] out object? metadata)
        {
            metadata = metadataName == MetadataName.RetryAfter.Name ? retryAfter : null;
            return metadata is not null;
        }
    }
}
