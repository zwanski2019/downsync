# Real-software control: nginx 1.27 with HTTP/1.1, HTTP/2 and HTTP/3

downsync should stay quiet in front of a correctly configured proxy. This is how the
`docs/runs/nginx-1.27.txt` run was made.

```bash
python -m downsync.lab.origin --port 18080 --certs ./certs        # lenient origin + self-signed cert
docker run --rm -d --name ds-nginx --network host \
  -v "$PWD/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$PWD/certs:/certs:ro" nginx:1.27
echo 127.0.0.1 > scope.txt
downsync scan https://127.0.0.1:9443/ --scope scope.txt --timeout 6
```

Result: no desync on any protocol. One differential: nginx's HTTP/2 path closes the
connection when a request has trailers (`client sent HEADERS frame with incorrect identifier`
in the info log), while its HTTP/3 path accepts and drops them. Not a bug in itself, but it is
exactly the kind of per-protocol difference downsync is built to surface.
