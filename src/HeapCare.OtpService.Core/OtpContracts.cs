namespace HeapCare.OtpService.Core;

public enum OtpChannel
{
    Email = 1,
    Sms = 2
}

public enum OtpVerifyStatus
{
    Verified = 1,
    InvalidOrExpired = 2
}

public enum OtpIssueStatus
{
    SecurityHoldBlocked = 1,
    Issued = 2,
    RateLimited = 3,
    InvalidRequest = 4
}

public sealed record OtpSecurityHoldOptions
{
    public bool SmtpRevocationConfirmed { get; init; }
    public bool SecurityReviewApproved { get; init; }
    public bool ProductionDeliveryEnabled { get; init; }

    public bool IsSecurityHoldActive =>
        !(SmtpRevocationConfirmed && SecurityReviewApproved && ProductionDeliveryEnabled);
}

public sealed record OtpPolicyOptions
{
    public int CodeLength { get; init; } = 6;
    public TimeSpan ChallengeTtl { get; init; } = TimeSpan.FromMinutes(5);
    public int MaxAttempts { get; init; } = 5;
    public TimeSpan ResendCooldown { get; init; } = TimeSpan.FromSeconds(60);
    public int MaxRequestsPerWindow { get; init; } = 5;
    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromMinutes(15);
    public string ActiveKeyId { get; init; } = "v1";
}

public sealed record OtpIssueRequest(
    Guid TenantId,
    string SubjectRef,
    OtpChannel Channel,
    string Recipient,
    string Purpose,
    string CorrelationId);

public sealed record OtpIssueResult(
    OtpIssueStatus Status,
    Guid? ChallengeId,
    DateTimeOffset? ExpiresAtUtc,
    string Message,
    string? SyntheticCodeForNonProdTestOnly = null);

public sealed record OtpVerifyRequest(
    Guid TenantId,
    Guid ChallengeId,
    string SubjectRef,
    string Purpose,
    string Code,
    string CorrelationId);

public sealed record OtpVerifyResult(
    OtpVerifyStatus Status,
    string Message);

public sealed record OtpChallengeRecord
{
    public required Guid ChallengeId { get; init; }
    public required Guid TenantId { get; init; }
    public required string SubjectRef { get; init; }
    public required OtpChannel Channel { get; init; }
    public required string RecipientHash { get; init; }
    public required string Purpose { get; init; }
    public required string KeyId { get; init; }
    public required byte[] VerifierMac { get; init; }
    public required DateTimeOffset CreatedAtUtc { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
    public required int MaxAttempts { get; init; }
    public int FailedAttempts { get; set; }
    public bool IsConsumed { get; set; }
    public bool IsSuperseded { get; set; }
}

public sealed record OtpAuditEvent(
    Guid EventId,
    string EventType,
    Guid TenantId,
    Guid? ChallengeId,
    string OpaqueSubjectRef,
    string Purpose,
    string Outcome,
    string CorrelationId,
    DateTimeOffset OccurredAtUtc);

public interface IOtpKeyProvider
{
    byte[] GetHmacKey(string keyId);
}

public interface IOtpChallengeStore
{
    Task SaveAndSupersedeActiveAsync(OtpChallengeRecord record, CancellationToken cancellationToken);
    Task<OtpVerifyStatus> TryVerifyAndConsumeAsync(
        Guid tenantId,
        Guid challengeId,
        string subjectRef,
        string purpose,
        DateTimeOffset nowUtc,
        Func<OtpChallengeRecord, bool> macVerifier,
        CancellationToken cancellationToken);
}

public interface IOtpRateLimiter
{
    Task<bool> TryAcquireAsync(
        Guid tenantId,
        string subjectRef,
        string recipientHash,
        DateTimeOffset nowUtc,
        OtpPolicyOptions policy,
        CancellationToken cancellationToken);
}

public interface IOtpAuditSink
{
    Task WriteAsync(OtpAuditEvent auditEvent, CancellationToken cancellationToken);
}

public interface IOtpDeliveryAdapter
{
    Task SendAsync(Guid challengeId, OtpChannel channel, string normalizedRecipient, string purpose, CancellationToken cancellationToken);
}
