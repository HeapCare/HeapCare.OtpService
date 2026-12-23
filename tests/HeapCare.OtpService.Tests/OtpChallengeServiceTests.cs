using System.Security.Cryptography;
using HeapCare.OtpService.Core;
using Xunit;

namespace HeapCare.OtpService.Tests;

public sealed class OtpChallengeServiceTests
{
    private sealed class TestKeyProvider : IOtpKeyProvider
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
        public byte[] GetHmacKey(string keyId) => _key;
    }

    private sealed class TestAuditSink : IOtpAuditSink
    {
        public List<OtpAuditEvent> Events { get; } = [];
        public Task WriteAsync(OtpAuditEvent auditEvent, CancellationToken cancellationToken)
        {
            lock (Events) Events.Add(auditEvent);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private static (OtpChallengeService Service, InMemoryAtomicOtpChallengeStore Store, TestAuditSink Audit, FakeTimeProvider Time)
        CreateSut(bool holdActive = false, OtpPolicyOptions? policy = null)
    {
        var store = new InMemoryAtomicOtpChallengeStore();
        var audit = new TestAuditSink();
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 23, 10, 0, 0, TimeSpan.Zero));
        var hold = new OtpSecurityHoldOptions
        {
            SmtpRevocationConfirmed = !holdActive,
            SecurityReviewApproved = !holdActive,
            ProductionDeliveryEnabled = !holdActive
        };
        var service = new OtpChallengeService(
            new TestKeyProvider(),
            store,
            new InMemoryAtomicOtpRateLimiter(),
            audit,
            hold,
            policy,
            time,
            deliveryAdapter: null,
            exposeTestCodeInNonProd: true);
        return (service, store, audit, time);
    }

    [Fact]
    public async Task SecurityHoldActive_BlocksAllChallengeIssuanceByDefault()
    {
        var (svc, _, audit, _) = CreateSut(holdActive: true);
        var res = await svc.IssueChallengeAsync(
            new OtpIssueRequest(Guid.NewGuid(), "subj-1", OtpChannel.Email, "synthetic@heapcare.invalid", "contact_verify", "corr-1"),
            CancellationToken.None);

        Assert.Equal(OtpIssueStatus.SecurityHoldBlocked, res.Status);
        Assert.Null(res.ChallengeId);
        Assert.Null(res.SyntheticCodeForNonProdTestOnly);
        Assert.Single(audit.Events);
        Assert.Equal("SecurityHoldActive", audit.Events[0].Outcome);
    }

    [Fact]
    public async Task IssuedChallenge_StoresOnlyKeyedVerifierAndRedactsPiiAndCodeFromAudit()
    {
        var (svc, store, audit, _) = CreateSut();
        var tenantId = Guid.NewGuid();
        var recipient = "  Synthetic.User@HeapCare.Invalid ";
        var res = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "patient-ref-01", OtpChannel.Email, recipient, "contact_verify", "corr-2"),
            CancellationToken.None);

        Assert.Equal(OtpIssueStatus.Issued, res.Status);
        Assert.NotNull(res.ChallengeId);
        Assert.NotNull(res.SyntheticCodeForNonProdTestOnly);
        Assert.Equal(6, res.SyntheticCodeForNonProdTestOnly!.Length);

        var stored = store.InspectForTests(res.ChallengeId!.Value)!;
        Assert.Equal("v1", stored.KeyId);
        Assert.Equal(32, stored.VerifierMac.Length);
        Assert.DoesNotContain("Synthetic.User", stored.RecipientHash, StringComparison.OrdinalIgnoreCase);

        var evt = Assert.Single(audit.Events);
        Assert.Equal("patient-ref-01", evt.OpaqueSubjectRef);
        Assert.DoesNotContain("Synthetic.User", evt.Outcome, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(res.SyntheticCodeForNonProdTestOnly, evt.Outcome, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConcurrentVerification_OnlyOneRequestSucceedsAndReplayIsBlocked()
    {
        var (svc, _, _, _) = CreateSut();
        var tenantId = Guid.NewGuid();
        var issued = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "subj-race", OtpChannel.Sms, "+91 98765-43210", "contact_verify", "corr-race"),
            CancellationToken.None);

        var tasks = Enumerable.Range(0, 8)
            .Select(i => svc.VerifyChallengeAsync(
                new OtpVerifyRequest(tenantId, issued.ChallengeId!.Value, "subj-race", "contact_verify", issued.SyntheticCodeForNonProdTestOnly!, $"corr-{i}"),
                CancellationToken.None))
            .ToArray();

        var results = await Task.WhenAll(tasks);
        Assert.Equal(1, results.Count(r => r.Status == OtpVerifyStatus.Verified));
        Assert.Equal(7, results.Count(r => r.Status == OtpVerifyStatus.InvalidOrExpired));
    }

    [Fact]
    public async Task CrossTenant_CrossPurpose_And_CrossSubject_AreRejectedWithGenericResponse()
    {
        var (svc, _, _, _) = CreateSut();
        var tenantA = Guid.NewGuid();
        var tenantB = Guid.NewGuid();
        var issued = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantA, "subj-a", OtpChannel.Email, "a@heapcare.invalid", "purpose_a", "corr-a"),
            CancellationToken.None);

        var wrongTenant = await svc.VerifyChallengeAsync(new OtpVerifyRequest(tenantB, issued.ChallengeId!.Value, "subj-a", "purpose_a", issued.SyntheticCodeForNonProdTestOnly!, "c1"), CancellationToken.None);
        var wrongSubject = await svc.VerifyChallengeAsync(new OtpVerifyRequest(tenantA, issued.ChallengeId!.Value, "subj-b", "purpose_a", issued.SyntheticCodeForNonProdTestOnly!, "c2"), CancellationToken.None);
        var wrongPurpose = await svc.VerifyChallengeAsync(new OtpVerifyRequest(tenantA, issued.ChallengeId!.Value, "subj-a", "purpose_b", issued.SyntheticCodeForNonProdTestOnly!, "c3"), CancellationToken.None);

        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, wrongTenant.Status);
        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, wrongSubject.Status);
        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, wrongPurpose.Status);
        Assert.Equal(wrongTenant.Message, wrongSubject.Message);
        Assert.Equal(wrongSubject.Message, wrongPurpose.Message);
    }

    [Fact]
    public async Task Expiry_MaxAttempts_And_ResendInvalidation_AreEnforced()
    {
        var policy = new OtpPolicyOptions
        {
            ChallengeTtl = TimeSpan.FromMinutes(2),
            MaxAttempts = 2,
            ResendCooldown = TimeSpan.FromSeconds(10),
            MaxRequestsPerWindow = 10
        };
        var (svc, _, _, time) = CreateSut(policy: policy);
        var tenantId = Guid.NewGuid();

        var first = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "subj-1", OtpChannel.Email, "u@heapcare.invalid", "verify", "c1"),
            CancellationToken.None);

        // Resend within cooldown is rate-limited
        var tooSoon = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "subj-1", OtpChannel.Email, "u@heapcare.invalid", "verify", "c2"),
            CancellationToken.None);
        Assert.Equal(OtpIssueStatus.RateLimited, tooSoon.Status);

        // Resend after cooldown supersedes first challenge
        time.Advance(TimeSpan.FromSeconds(15));
        var second = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "subj-1", OtpChannel.Email, "u@heapcare.invalid", "verify", "c3"),
            CancellationToken.None);
        Assert.Equal(OtpIssueStatus.Issued, second.Status);

        var useFirst = await svc.VerifyChallengeAsync(
            new OtpVerifyRequest(tenantId, first.ChallengeId!.Value, "subj-1", "verify", first.SyntheticCodeForNonProdTestOnly!, "c4"),
            CancellationToken.None);
        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, useFirst.Status);

        // Two wrong attempts lock out second challenge
        for (var i = 0; i < 2; i++)
        {
            var bad = await svc.VerifyChallengeAsync(
                new OtpVerifyRequest(tenantId, second.ChallengeId!.Value, "subj-1", "verify", "000000", $"bad-{i}"),
                CancellationToken.None);
            Assert.Equal(OtpVerifyStatus.InvalidOrExpired, bad.Status);
        }

        var lockedOut = await svc.VerifyChallengeAsync(
            new OtpVerifyRequest(tenantId, second.ChallengeId!.Value, "subj-1", "verify", second.SyntheticCodeForNonProdTestOnly!, "c5"),
            CancellationToken.None);
        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, lockedOut.Status);

        // Expiry boundary on third challenge
        time.Advance(TimeSpan.FromSeconds(15));
        var third = await svc.IssueChallengeAsync(
            new OtpIssueRequest(tenantId, "subj-1", OtpChannel.Email, "u@heapcare.invalid", "verify", "c6"),
            CancellationToken.None);
        time.Advance(TimeSpan.FromMinutes(2));
        var expired = await svc.VerifyChallengeAsync(
            new OtpVerifyRequest(tenantId, third.ChallengeId!.Value, "subj-1", "verify", third.SyntheticCodeForNonProdTestOnly!, "c7"),
            CancellationToken.None);
        Assert.Equal(OtpVerifyStatus.InvalidOrExpired, expired.Status);
    }
}
