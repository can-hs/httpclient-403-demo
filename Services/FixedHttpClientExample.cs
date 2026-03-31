namespace HttpClient403Demo.Services;

using System.Net;

internal sealed class FixedHttpClientExample
{
    public async Task ExecuteAsync(Uri targetUri, CancellationToken cancellationToken = default)
    {
        using var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip |
                                     DecompressionMethods.Deflate |
                                     DecompressionMethods.Brotli,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        };

        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(15),
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact
        };

        using var request = new HttpRequestMessage(HttpMethod.Get, targetUri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };

        request.Headers.UserAgent.ParseAdd(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
            "(KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36");
        request.Headers.Accept.ParseAdd(
            "text/html,application/xhtml+xml,application/xml;q=0.9," +
            "application/json;q=0.8,*/*;q=0.7");
        request.Headers.Connection.Add("keep-alive");

        using var response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

        await Program.WriteResponseAsync("FIXED REQUEST", targetUri, response, cancellationToken);
    }
}
