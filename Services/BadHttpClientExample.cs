namespace HttpClient403Demo.Services;

internal sealed class BadHttpClientExample
{
    public async Task ExecuteAsync(Uri targetUri, CancellationToken cancellationToken = default)
    {
        using var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };

        using var response = await client.GetAsync(
            targetUri,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);

        await Program.WriteResponseAsync("BAD REQUEST", targetUri, response, cancellationToken);
    }
}
