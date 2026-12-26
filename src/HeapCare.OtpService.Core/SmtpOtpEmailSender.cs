using System.Net;
using System.Net.Mail;

namespace HeapCare.OtpService.Core;

/// <summary>
/// Runtime SMTP configuration loaded exclusively from environment variables.
/// Never store real SMTP passwords or API keys in source control or appsettings files.
/// </summary>
public sealed record SmtpOtpOptions
{
    public string Host { get; init; } = string.Empty;
    public int Port { get; init; } = 587;
    public bool UseTls { get; init; } = true;
    public string Username { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string FromAddress { get; init; } = string.Empty;
    public string FromName { get; init; } = "HeapCare";

    public static SmtpOtpOptions FromEnvironment() =>
        new()
        {
            Host = Environment.GetEnvironmentVariable("SMTP_HOST")?.Trim() ?? string.Empty,
            Port = int.TryParse(Environment.GetEnvironmentVariable("SMTP_PORT"), out var port) ? port : 587,
            UseTls = !bool.TryParse(Environment.GetEnvironmentVariable("SMTP_USE_TLS"), out var tls) || tls,
            Username = Environment.GetEnvironmentVariable("SMTP_USERNAME")?.Trim() ?? string.Empty,
            Password = Environment.GetEnvironmentVariable("SMTP_PASSWORD")?.Trim() ?? string.Empty,
            FromAddress = Environment.GetEnvironmentVariable("SMTP_FROM_ADDRESS")?.Trim() ?? string.Empty,
            FromName = Environment.GetEnvironmentVariable("SMTP_FROM_NAME")?.Trim() is { Length: > 0 } name
                ? name
                : "HeapCare"
        };

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Host))
            throw new InvalidOperationException("SMTP_HOST is required.");
        if (Port is < 1 or > 65535)
            throw new InvalidOperationException("SMTP_PORT must be between 1 and 65535.");
        if (string.IsNullOrWhiteSpace(FromAddress) || !MailAddress.TryCreate(FromAddress, out _))
            throw new InvalidOperationException("A valid SMTP_FROM_ADDRESS is required.");
        if (string.IsNullOrWhiteSpace(Username) != string.IsNullOrWhiteSpace(Password))
            throw new InvalidOperationException("SMTP_USERNAME and SMTP_PASSWORD must both be set when using authentication.");
    }
}

/// <summary>
/// Email OTP delivery adapter backed by runtime SMTP settings.
/// Enforces OtpSecurityHoldOptions fail-closed before attempting any network send,
/// and never includes credentials or OTP codes in error messages.
/// </summary>
public sealed class SmtpOtpEmailSender
{
    private readonly SmtpOtpOptions _options;
    private readonly OtpSecurityHoldOptions _securityHold;

    public SmtpOtpEmailSender(SmtpOtpOptions options, OtpSecurityHoldOptions securityHold)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _securityHold = securityHold ?? throw new ArgumentNullException(nameof(securityHold));
    }

    public async Task SendOtpEmailAsync(
        string recipientEmail,
        string oneTimeCode,
        string purpose,
        TimeSpan expiresIn,
        CancellationToken cancellationToken)
    {
        if (_securityHold.IsSecurityHoldActive)
            throw new InvalidOperationException("OTP SMTP delivery is blocked while the security hold is active.");

        _options.Validate();

        if (string.IsNullOrWhiteSpace(recipientEmail) || !MailAddress.TryCreate(recipientEmail.Trim(), out var toAddress))
            throw new ArgumentException("A valid recipient email address is required.", nameof(recipientEmail));
        if (string.IsNullOrWhiteSpace(oneTimeCode))
            throw new ArgumentException("OTP code is required.", nameof(oneTimeCode));
        if (string.IsNullOrWhiteSpace(purpose))
            throw new ArgumentException("OTP purpose is required.", nameof(purpose));

        var minutes = Math.Max(1, (int)Math.Ceiling(expiresIn.TotalMinutes));
        var safePurpose = purpose.Trim();

        using var message = new MailMessage
        {
            From = new MailAddress(_options.FromAddress, _options.FromName),
            Subject = "Your HeapCare verification code",
            Body = $"Your HeapCare one-time verification code for {safePurpose} is: {oneTimeCode}\n\n" +
                   $"This code expires in {minutes} minute(s). Do not share this code with anyone.",
            IsBodyHtml = false
        };
        message.To.Add(toAddress);

        using var client = new SmtpClient(_options.Host, _options.Port)
        {
            EnableSsl = _options.UseTls,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            UseDefaultCredentials = false
        };

        if (!string.IsNullOrWhiteSpace(_options.Username))
        {
            client.Credentials = new NetworkCredential(_options.Username, _options.Password);
        }

        try
        {
            await client.SendMailAsync(message, cancellationToken);
        }
        catch (SmtpException)
        {
            // Never leak SMTP credentials, recipient address, or OTP code in exception messages.
            throw new InvalidOperationException("SMTP delivery failed. Check runtime SMTP configuration and provider status.");
        }
    }
}
