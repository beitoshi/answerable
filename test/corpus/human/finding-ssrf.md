# SSRF in PDF Thumbnail Fetcher

`POST /api/v1/thumbnails` fetches arbitrary URLs supplied in `sourceUrl` without blocking link-local metadata addresses.

```bash
curl -X POST https://staging.example.com/api/v1/thumbnails \
  -d '{"sourceUrl":"http://169.254.169.254/latest/meta-data/"}'
```

The endpoint returned `HTTP 200` with EC2 instance metadata headers. Restrict outbound requests to an allowlist of HTTPS hosts and require IMDSv2 on the worker nodes.
