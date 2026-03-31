# HttpClient 403 Investigation Repro

This repository is a minimal .NET 8 investigation harness for a class of production issues where a request made with `HttpClient` is blocked with `403 Forbidden`, while the same origin succeeds once the client behaves more like a browser or a hardened edge-aware service client.

The project is intentionally not wired to an arbitrary public website. Instead, it starts a loopback edge-policy simulator that reproduces the observable symptom in a deterministic way:

- A plain `HttpClient` request is rejected with `403`.
- A hardened `SocketsHttpHandler` configuration succeeds with `200`.

That keeps the repro stable while still modeling the real failure mode seen behind Cloudflare, Akamai, Fastly, reverse proxies, and custom WAF rules.

## What The Demo Shows

The application runs two requests against the same protected endpoint:

1. `BadHttpClientExample`
   Uses the default `HttpClient` surface with no header shaping and no explicit connection strategy.

2. `FixedHttpClientExample`
   Uses `SocketsHttpHandler` with:
   - forced HTTP/1.1
   - automatic decompression
   - pooled connection lifetime
   - browser-like `User-Agent`
   - explicit `Accept`
   - `Connection: keep-alive`

The protected endpoint evaluates the incoming request the way an edge service often does:

- protocol selection
- browser fingerprint hints
- compression negotiation
- connection behavior

If the request fingerprint is suspicious or incomplete, the edge simulator returns `403`.

## Why `HttpClient` Can Get Blocked

In production, a `403` from an origin behind a CDN or WAF is often not an authorization problem. It can be a transport-shape problem.

Common causes include:

- Missing browser-like headers such as `User-Agent` or meaningful `Accept`
- No compression negotiation, which makes the request look unlike a modern browser or mature service client
- HTTP/2 or ALPN behavior that does not match the allow-listed client profile
- TLS fingerprint differences that anti-bot systems use alongside HTTP metadata
- Stale pooled connections or intermediary behavior that exposes inconsistent request patterns

This repository focuses on the parts you can directly control in .NET application code: handler selection, HTTP version policy, connection lifetime, and request headers.

## Root Cause In This Repro

The failing request uses the default client shape:

- no explicit `User-Agent`
- no explicit `Accept`
- no automatic decompression
- no explicit keep-alive hint

The fixed request changes the HTTP behavior to match what an edge policy expects:

- `SocketsHttpHandler` is used to control low-level behavior
- HTTP/1.1 is forced with `RequestVersionExact`
- decompression is enabled so `Accept-Encoding` is negotiated automatically
- connection lifetime is bounded
- request headers are shaped to resemble a legitimate browser or hardened service profile

In .NET, `SocketsHttpHandler` owns the transport knobs such as decompression and connection pooling, while HTTP version selection is enforced on `HttpClient` or `HttpRequestMessage`. The implementation in this repo follows that split deliberately.

## Why Force HTTP/1.1

HTTP/2 is usually desirable, but it is not always neutral in front of anti-bot or edge filtering systems. Some vendors and custom policies score requests differently based on protocol negotiation, header shape, connection reuse, or TLS metadata observed during handshake.

Forcing HTTP/1.1 is a pragmatic mitigation when:

- the remote edge behaves differently for HTTP/2 versus HTTP/1.1
- an upstream appliance has imperfect HTTP/2 handling
- you need the closest possible match to a known-good browser or legacy integration path

This is not presented as a universal best practice. It is a targeted mitigation when investigation shows protocol-level behavior is part of the block.

## Project Layout

```text
Program.cs
Services/
  BadHttpClientExample.cs
  FixedHttpClientExample.cs
```

`Program.cs` hosts the loopback edge simulator and orchestrates the investigation run.

## Running The Repro

From the repository root:

```powershell
dotnet run
```

Expected output includes the following sections:

```text
=== BAD REQUEST ===
Status: 403

=== FIXED REQUEST ===
Status: 200
```

The full console output also includes:

- negotiated response protocol
- response headers
- block reason from the edge simulator
- structured response body showing the evaluated request fingerprint

## Engineering Takeaway

When a remote system returns `403` to `HttpClient`, assume the request can be rejected before application authorization logic is reached. Investigate the full transport profile:

- HTTP version and version policy
- header completeness
- compression negotiation
- connection reuse and pool lifetime
- CDN or WAF behavior at the edge

The fix is rarely “add one magic header.” It is usually a combination of transport and request-shaping changes that make the client predictable to the infrastructure in front of the origin.
