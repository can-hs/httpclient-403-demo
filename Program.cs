namespace HttpClient403Demo;

using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using HttpClient403Demo.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal static class Program
{
    public static async Task Main(string[] args)
    {
        var port = GetAvailableTcpPort();
        var targetUri = new Uri($"http://127.0.0.1:{port}/edge-protected/resource");

        await using var app = BuildEdgeProtectionSimulator(args, port);
        await app.StartAsync();

        try
        {
            Console.WriteLine("HTTP client investigation repro");
            Console.WriteLine($"Target: {targetUri}");
            Console.WriteLine("The endpoint simulates a CDN/WAF edge rule-set that blocks suspicious request fingerprints.");
            Console.WriteLine();

            var badExample = new BadHttpClientExample();
            await badExample.ExecuteAsync(targetUri);

            Console.WriteLine();

            var fixedExample = new FixedHttpClientExample();
            await fixedExample.ExecuteAsync(targetUri);
        }
        finally
        {
            await app.StopAsync();
        }
    }

    private static WebApplication BuildEdgeProtectionSimulator(string[] args, int port)
    {
        var builder = WebApplication.CreateSlimBuilder(args);
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.ListenLocalhost(port);
        });

        builder.Services.AddResponseCompression(options =>
        {
            options.EnableForHttps = true;
            options.Providers.Add<GzipCompressionProvider>();
        });

        builder.Services.Configure<GzipCompressionProviderOptions>(options =>
        {
            options.Level = CompressionLevel.Fastest;
        });

        builder.Services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.WriteIndented = true;
        });

        var app = builder.Build();
        app.UseResponseCompression();

        app.MapGet("/edge-protected/resource", (HttpContext context) =>
        {
            var evaluation = EdgePolicyEvaluation.From(context);

            context.Response.Headers["Cache-Control"] = "no-store";
            context.Response.Headers["X-Edge-Decision"] = evaluation.Decision;
            context.Response.Headers["X-Observed-Protocol"] = evaluation.ObservedProtocol;

            if (evaluation.BlockReasons.Count > 0)
            {
                context.Response.Headers["X-Block-Reason"] = "request-fingerprint-mismatch";
                return Results.Json(evaluation, statusCode: StatusCodes.Status403Forbidden);
            }

            return Results.Json(evaluation, statusCode: StatusCodes.Status200OK);
        });

        return app;
    }

    internal static async Task WriteResponseAsync(
        string banner,
        Uri targetUri,
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        var body = await response.Content.ReadAsStringAsync(cancellationToken);

        Console.WriteLine($"=== {banner} ===");
        Console.WriteLine($"Method: GET");
        Console.WriteLine($"Uri: {targetUri}");
        Console.WriteLine($"HTTP Version: {response.Version}");
        Console.WriteLine($"Status: {(int)response.StatusCode}");
        Console.WriteLine($"Reason: {response.ReasonPhrase}");
        Console.WriteLine("Headers:");

        foreach (var header in response.Headers.OrderBy(header => header.Key, StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine($"  {header.Key}: {string.Join(", ", header.Value)}");
        }

        foreach (var header in response.Content.Headers.OrderBy(header => header.Key, StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine($"  {header.Key}: {string.Join(", ", header.Value)}");
        }

        if (!response.IsSuccessStatusCode)
        {
            Console.WriteLine("Failure: request was rejected by the edge policy simulator.");
        }

        Console.WriteLine("Body:");
        Console.WriteLine(body);
    }

    private static int GetAvailableTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}

internal sealed record EdgePolicyEvaluation(
    string Decision,
    string Summary,
    string ObservedProtocol,
    string? UserAgent,
    string? Accept,
    string? AcceptEncoding,
    string? Connection,
    IReadOnlyList<string> BlockReasons,
    DateTimeOffset ObservedAtUtc)
{
    public static EdgePolicyEvaluation From(HttpContext context)
    {
        var request = context.Request;
        var blockReasons = new List<string>();

        var userAgent = request.Headers.UserAgent.ToString();
        if (string.IsNullOrWhiteSpace(userAgent) || !userAgent.Contains("Mozilla", StringComparison.OrdinalIgnoreCase))
        {
            blockReasons.Add("Missing or non-browser User-Agent.");
        }

        var accept = request.Headers.Accept.ToString();
        if (string.IsNullOrWhiteSpace(accept))
        {
            blockReasons.Add("Accept header is missing.");
        }
        else if (!accept.Contains("application/json", StringComparison.OrdinalIgnoreCase) &&
                 !accept.Contains("text/html", StringComparison.OrdinalIgnoreCase))
        {
            blockReasons.Add("Accept header does not advertise common browser or API media types.");
        }

        var acceptEncoding = request.Headers.AcceptEncoding.ToString();
        if (string.IsNullOrWhiteSpace(acceptEncoding) ||
            (!acceptEncoding.Contains("gzip", StringComparison.OrdinalIgnoreCase) &&
             !acceptEncoding.Contains("br", StringComparison.OrdinalIgnoreCase)))
        {
            blockReasons.Add("Compression negotiation is missing (no gzip or br Accept-Encoding).");
        }

        var connection = request.Headers.Connection.ToString();
        if (string.IsNullOrWhiteSpace(connection) ||
            !connection.Contains("keep-alive", StringComparison.OrdinalIgnoreCase))
        {
            blockReasons.Add("Connection hint is not explicitly keep-alive.");
        }

        if (!string.Equals(request.Protocol, "HTTP/1.1", StringComparison.OrdinalIgnoreCase))
        {
            blockReasons.Add($"Unexpected protocol '{request.Protocol}'. The allow-listed profile expects HTTP/1.1.");
        }

        var decision = blockReasons.Count == 0 ? "allowed" : "blocked";

        return new EdgePolicyEvaluation(
            Decision: decision,
            Summary: decision == "allowed"
                ? "Request fingerprint matched the hardened client profile and was accepted."
                : "Request fingerprint diverged from the allow-listed browser profile typically expected by CDN or WAF edge rules.",
            ObservedProtocol: request.Protocol,
            UserAgent: string.IsNullOrWhiteSpace(userAgent) ? null : userAgent,
            Accept: string.IsNullOrWhiteSpace(accept) ? null : accept,
            AcceptEncoding: string.IsNullOrWhiteSpace(acceptEncoding) ? null : acceptEncoding,
            Connection: string.IsNullOrWhiteSpace(connection) ? null : connection,
            BlockReasons: blockReasons,
            ObservedAtUtc: DateTimeOffset.UtcNow);
    }
}
