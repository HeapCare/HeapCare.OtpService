using HeapCare.OtpService.Core;
using Xunit;

namespace HeapCare.OtpService.Tests;

public sealed class SmtpOtpEmailSenderTests
{
    [Fact]
    public async Task SendOtpEmailAsync_BlocksWhenSecurityHoldIsActive()
    {
        var options = new SmtpOtpOptions
        {
            Host = "smtp.example.test",
            Port = 587,
            UseTls = true,
            Username = "user",
            Password = "super-secret-password",
            FromAddress = "no-reply@example.test"
        };
        var hold = new OtpSecurityHoldOptions(); // defaults fail-closed
        var sender = new SmtpOtpEmailSender(options, hold);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            sender.SendOtpEmailAsync("patient@example.test", "123456", "login", TimeSpan.FromMinutes(5), CancellationToken.None));

        Assert.Contains("security hold", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("super-secret-password", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("123456", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Validate_RejectsIncompleteAuthAndMissingHost()
    {
        var missingHost = new SmtpOtpOptions { FromAddress = "no-reply@example.test" };
        Assert.Throws<InvalidOperationException>(() => missingHost.Validate());

        var partialAuth = new SmtpOtpOptions
        {
            Host = "smtp.example.test",
            Port = 587,
            FromAddress = "no-reply@example.test",
            Username = "user",
            Password = ""
        };
        Assert.Throws<InvalidOperationException>(() => partialAuth.Validate());
    }

    [Fact]
    public void Validate_AcceptsValidConfiguration()
    {
        var options = new SmtpOtpOptions
        {
            Host = "smtp.gmail.com",
            Port = 587,
            UseTls = true,
            Username = "heapcare@gmail.com",
            Password = "placeholder-runtime-value",
            FromAddress = "heapcare@gmail.com",
            FromName = "HeapCare"
        };

        options.Validate();
    }
}
