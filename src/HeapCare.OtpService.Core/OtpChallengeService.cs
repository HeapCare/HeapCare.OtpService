using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HeapCare.OtpService.Core;

public sealed class OtpChallengeService(
    IOtpKeyProvider keyProvider,
    IOtpChallengeStore challengeStore,
    IOtpRateLimiter rateLimiter,
    IOtpAuditSink auditSink,
    OtpSecurityHoldOptions securityHold,
    OtpPolicyOptions? policy = null,
    TimeProvider? timeProvider = null,
    IOtpDeliveryAdapter? deliveryAdapter = null,
    bool exposeTestCodeInNonProd = false)
{
    private readonly OtpPolicyOptions _policy = policy ?? new OtpPolicyOptions();
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private static readonly Regex EmailPattern = new(@"^[^@\s]+@[^@\s]+\.[^@\s]+$", RegexOptions.Compiled);
    private static readonly Regex E164Pattern = new(@"^\+[1-9]\d{7,14}$", RegexOptions.Compiled);

    public async Task<OtpIssueResult> IssueChallengeAsync(OtpIssueRequest request, CancellationToken cancellationToken)
    {
        if (request.TenantId == Guid.Empty ||
            string.IsNullOrWhiteSpace(request.SubjectRef) ||
            string.IsNullOrWhiteSpace(request.Purpose) ||
            string.IsNullOrWhiteSpace(request.CorrelationId) ||
            !TryNormalizeRecipient(request.Channel, request.Recipient, out var normalizedRecipient))
        {
            return new OtpIssueResult(OtpIssueStatus.InvalidRequest, null, null, "Invalid challenge request.");
        }

        var now = _time.GetUtcNow();
        var key = keyProvider.GetHmacKey(_policy.ActiveKeyId);
        var recipientHash = ComputeHexMac(key, $"recipient:{request.TenantId:D}:{request.Channel}:{normalizedRecipient}");

        // Security hold MUST block live/production delivery until SMTP revocation + security sign-off.
        if (securityHold.IsSecurityHoldActive)
        {
            await auditSink.WriteAsync(new OtpAuditEvent(
                Guid.NewGuid(),
                "OtpChallengeBlocked",
                request.TenantId,
                null,
                request.SubjectRef.Trim(),
                request.Purpose.Trim(),
                "SecurityHoldActive",
                request.CorrelationId,
                now), cancellationToken);

            return new OtpIssueResult(
                OtpIssueStatus.SecurityHoldBlocked,
                null,
                null,
                "OTP delivery is disabled while the repository security hold is active.");
        }

        if (!await rateLimiter.TryAcquireAsync(request.TenantId, request.SubjectRef.Trim(), recipientHash, now, _policy, cancellationToken))
        {
            await auditSink.WriteAsync(new OtpAuditEvent(
                Guid.NewGuid(),
                "OtpChallengeRateLimited",
                request.TenantId,
                null,
                request.SubjectRef.Trim(),
                request.Purpose.Trim(),
                "RateLimited",
                request.CorrelationId,
                now), cancellationToken);

            return new OtpIssueResult(
                OtpIssueStatus.RateLimited,
                null,
                null,
                "Challenge request accepted if eligible.");
        }

        var challengeId = Guid.NewGuid();
        var code = GenerateNumericCode(_policy.CodeLength);
        var expiresAt = now.Add(_policy.ChallengeTtl);
        var verifierMac = ComputeChallengeMac(
            key,
            request.TenantId,
            challengeId,
            request.SubjectRef.Trim(),
            request.Purpose.Trim(),
            code);

        var record = new OtpChallengeRecord
        {
            ChallengeId = challengeId,
            TenantId = request.TenantId,
            SubjectRef = request.SubjectRef.Trim(),
            Channel = request.Channel,
            RecipientHash = recipientHash,
            Purpose = request.Purpose.Trim(),
            KeyId = _policy.ActiveKeyId,
            VerifierMac = verifierMac,
            CreatedAtUtc = now,
            ExpiresAtUtc = expiresAt,
            MaxAttempts = _policy.MaxAttempts
        };

        await challengeStore.SaveAndSupersedeActiveAsync(record, cancellationToken);

        if (deliveryAdapter is not null)
        {
            await deliveryAdapter.SendAsync(challengeId, request.Channel, normalizedRecipient, record.Purpose, cancellationToken);
        }

        await auditSink.WriteAsync(new OtpAuditEvent(
            Guid.NewGuid(),
            "OtpChallengeIssued",
            request.TenantId,
            challengeId,
            record.SubjectRef,
            record.Purpose,
            "Issued",
            request.CorrelationId,
            now), cancellationToken);

        return new OtpIssueResult(
            OtpIssueStatus.Issued,
            challengeId,
            expiresAt,
            "Challenge issued.",
            exposeTestCodeInNonProd ? code : null);
    }

    public async Task<OtpVerifyResult> VerifyChallengeAsync(OtpVerifyRequest request, CancellationToken cancellationToken)
    {
        if (request.TenantId == Guid.Empty ||
            request.ChallengeId == Guid.Empty ||
            string.IsNullOrWhiteSpace(request.SubjectRef) ||
            string.IsNullOrWhiteSpace(request.Purpose) ||
            string.IsNullOrWhiteSpace(request.Code) ||
            string.IsNullOrWhiteSpace(request.CorrelationId))
        {
            return new OtpVerifyResult(OtpVerifyStatus.InvalidOrExpired, "Verification code is invalid or expired.");
        }

        var now = _time.GetUtcNow();
        var subject = request.SubjectRef.Trim();
        var purpose = request.Purpose.Trim();
        var code = request.Code.Trim();

        var status = await challengeStore.TryVerifyAndConsumeAsync(
            request.TenantId,
            request.ChallengeId,
            subject,
            purpose,
            now,
            record =>
            {
                var key = keyProvider.GetHmacKey(record.KeyId);
                var candidateMac = ComputeChallengeMac(key, record.TenantId, record.ChallengeId, record.SubjectRef, record.Purpose, code);
                return CryptographicOperations.FixedTimeEquals(candidateMac, record.VerifierMac);
            },
            cancellationToken);

        await auditSink.WriteAsync(new OtpAuditEvent(
            Guid.NewGuid(),
            "OtpChallengeVerified",
            request.TenantId,
            request.ChallengeId,
            subject,
            purpose,
            status == OtpVerifyStatus.Verified ? "Verified" : "Rejected",
            request.CorrelationId,
            now), cancellationToken);

        // Enumeration-resistant: all failure modes return the exact same status and message.
        return status == OtpVerifyStatus.Verified
            ? new OtpVerifyResult(OtpVerifyStatus.Verified, "Challenge verified.")
            : new OtpVerifyResult(OtpVerifyStatus.InvalidOrExpired, "Verification code is invalid or expired.");
    }

    public static bool TryNormalizeRecipient(OtpChannel channel, string rawRecipient, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(rawRecipient)) return false;
        var trimmed = rawRecipient.Trim();
        if (channel == OtpChannel.Email)
        {
            var lower = trimmed.ToLowerInvariant();
            if (!EmailPattern.IsMatch(lower)) return false;
            normalized = lower;
            return true;
        }

        var compact = Regex.Replace(trimmed, @"[\s\-()]", "");
        if (!E164Pattern.IsMatch(compact)) return false;
        normalized = compact;
        return true;
    }

    private static string GenerateNumericCode(int length)
    {
        if (length < 6 || length > 10)
            throw new ArgumentOutOfRangeException(nameof(length), "OTP length must be between 6 and 10 digits.");

        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = (char)('0' + RandomNumberGenerator.GetInt32(0, 10));
        }
        return new string(chars);
    }

    private static byte[] ComputeChallengeMac(
        byte[] key,
        Guid tenantId,
        Guid challengeId,
        string subjectRef,
        string purpose,
        string code)
    {
        var payload = $"{tenantId:D}|{challengeId:D}|{subjectRef}|{purpose}|{code}";
        return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload));
    }

    private static string ComputeHexMac(byte[] key, string payload) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload)));
}
