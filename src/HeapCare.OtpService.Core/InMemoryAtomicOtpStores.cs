using System.Collections.Concurrent;

namespace HeapCare.OtpService.Core;

public sealed class InMemoryAtomicOtpChallengeStore : IOtpChallengeStore
{
    private readonly ConcurrentDictionary<Guid, OtpChallengeRecord> _byId = new();
    private readonly Lock _gate = new();

    public Task SaveAndSupersedeActiveAsync(OtpChallengeRecord record, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            foreach (var existing in _byId.Values)
            {
                if (existing.TenantId == record.TenantId &&
                    string.Equals(existing.SubjectRef, record.SubjectRef, StringComparison.Ordinal) &&
                    string.Equals(existing.Purpose, record.Purpose, StringComparison.Ordinal) &&
                    !existing.IsConsumed &&
                    !existing.IsSuperseded)
                {
                    existing.IsSuperseded = true;
                }
            }
            _byId[record.ChallengeId] = record;
        }
        return Task.CompletedTask;
    }

    public Task<OtpVerifyStatus> TryVerifyAndConsumeAsync(
        Guid tenantId,
        Guid challengeId,
        string subjectRef,
        string purpose,
        DateTimeOffset nowUtc,
        Func<OtpChallengeRecord, bool> macVerifier,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (!_byId.TryGetValue(challengeId, out var record))
                return Task.FromResult(OtpVerifyStatus.InvalidOrExpired);

            if (record.TenantId != tenantId ||
                !string.Equals(record.SubjectRef, subjectRef, StringComparison.Ordinal) ||
                !string.Equals(record.Purpose, purpose, StringComparison.Ordinal))
            {
                return Task.FromResult(OtpVerifyStatus.InvalidOrExpired);
            }

            if (record.IsConsumed || record.IsSuperseded || nowUtc >= record.ExpiresAtUtc || record.FailedAttempts >= record.MaxAttempts)
                return Task.FromResult(OtpVerifyStatus.InvalidOrExpired);

            if (!macVerifier(record))
            {
                record.FailedAttempts++;
                return Task.FromResult(OtpVerifyStatus.InvalidOrExpired);
            }

            record.IsConsumed = true;
            return Task.FromResult(OtpVerifyStatus.Verified);
        }
    }

    public OtpChallengeRecord? InspectForTests(Guid challengeId) =>
        _byId.TryGetValue(challengeId, out var record) ? record : null;
}

public sealed class InMemoryAtomicOtpRateLimiter : IOtpRateLimiter
{
    private readonly Dictionary<string, (DateTimeOffset LastIssuedUtc, List<DateTimeOffset> Window)> _buckets = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public Task<bool> TryAcquireAsync(
        Guid tenantId,
        string subjectRef,
        string recipientHash,
        DateTimeOffset nowUtc,
        OtpPolicyOptions policy,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var key = $"{tenantId:D}:{subjectRef}:{recipientHash}";
        lock (_gate)
        {
            if (!_buckets.TryGetValue(key, out var state))
            {
                state = (DateTimeOffset.MinValue, new List<DateTimeOffset>());
                _buckets[key] = state;
            }

            if (state.LastIssuedUtc != DateTimeOffset.MinValue &&
                nowUtc - state.LastIssuedUtc < policy.ResendCooldown)
            {
                return Task.FromResult(false);
            }

            state.Window.RemoveAll(ts => nowUtc - ts >= policy.RateLimitWindow);
            if (state.Window.Count >= policy.MaxRequestsPerWindow)
            {
                return Task.FromResult(false);
            }

            state.Window.Add(nowUtc);
            _buckets[key] = (nowUtc, state.Window);
            return Task.FromResult(true);
        }
    }
}
