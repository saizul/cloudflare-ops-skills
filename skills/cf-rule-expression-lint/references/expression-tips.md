# Rules language tips

- Sets use `in`: `ip.src in {192.0.2.0/24 198.51.100.7}`, `http.request.method in {"POST" "PUT"}`.
- Paths and hosts compare case-sensitively. `lower(http.request.uri.path) eq "/wp-login.php"`
  catches `/WP-LOGIN.php` too.
- `and` binds tighter than `or`. Write `(a or b) and c` with parentheses.
- Prefer `starts_with(http.request.uri.path, "/wp-admin/")` or `wildcard` over regex.
- Use `ip.src.country`, not the older `ip.geoip.country`.
- Exclude logged-in sessions from cache rules with `not http.cookie contains "wordpress_logged_in"`.
- Test changed rules in log or challenge mode before block, and check Security Events.

Field names and functions change over time; confirm against the Cloudflare Ruleset Engine
documentation for anything the script reports as unknown.
