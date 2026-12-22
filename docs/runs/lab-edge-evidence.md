## downsync evidence for https://127.0.0.1:8443/

Scanned 2026-12-22T13:41:58Z with downsync 0.1.0.

```
probe        h1              h2              h3
cl-mismatch                  rejected        DESYNC
cl-split                     rejected        DESYNC
te-header                    rejected        DESYNC
te-upper                     rejected        DESYNC
te-space                     rejected        DESYNC
crlf-value                   rejected        DESYNC
crlf-name                    rejected        DESYNC
crlf-path                    rejected        DESYNC
te-trailer                   rejected        DESYNC
cl-trailer                   clean           DESYNC
h1-cl-te     rejected
h1-te-cl     rejected
```

### H3 cl-mismatch: content-length larger than the body

RFC 9113 8.1.1 / RFC 9114 4.1.2 make this malformed. A front-end that copies the client's content-length into the HTTP/1.1 request (H2.CL / H3.CL) lets you set where the back-end thinks the request ends.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes cl-mismatch`

### H3 cl-split: content-length lie across several DATA frames

Same as cl-mismatch, with the body split over three frames, for stacks that only check the first DATA frame.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes cl-split`

### H3 te-header: transfer-encoding: chunked header

Connection-specific fields are banned in HTTP/2 and HTTP/3. A front-end that forwards it (H2.TE / H3.TE) hands body framing to you.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes te-header`

### H3 te-upper: Transfer-Encoding with uppercase letters

Uppercase field names are malformed in HTTP/2 and HTTP/3. Filters that match lowercase "transfer-encoding" miss it, lenient HTTP/1.1 back-ends still honour it.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes te-upper`

### H3 te-space: transfer-encoding with a space before the colon

The name becomes "transfer-encoding " on the binary side. Many HTTP/1.1 parsers trim it.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes te-space`

### H3 crlf-value: CRLF in a header value injects transfer-encoding

If the front-end writes the value into HTTP/1.1 without rejecting CR/LF, the back-end sees a second header line.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes crlf-value`

### H3 crlf-name: CRLF in a header name injects transfer-encoding

Same as crlf-value, smuggled through the field name instead.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.02s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes crlf-name`

### H3 crlf-path: CRLF in :path injects a header into the request line

The front-end builds "POST <path> HTTP/1.1" from :path. A newline there adds headers before the real ones.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes crlf-path`

### H3 te-trailer: transfer-encoding sent as a trailer

Buffering front-ends that fold trailers into the forwarded header block move framing control into the trailer section, which most filters never look at.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.02s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes te-trailer`

### H3 cl-trailer: content-length sent as a trailer

Same as te-trailer with content-length.

| run | well-framed request | invalid twin |
|---|---|---|
| 1 | 200 in 0.01s | 504 in 4.01s |
| 2 | 200 in 0.01s | 504 in 4.01s |

Reproduce: `downsync scan https://127.0.0.1:8443/ --protocols h3 --probes cl-trailer`
