# A safe "cache HTML for anonymous visitors" rule (WordPress)

Expression (adapt paths to the site):

```
(http.request.method in {"GET" "HEAD"}
 and not starts_with(http.request.uri.path, "/wp-admin")
 and not http.request.uri.path in {"/wp-login.php" "/xmlrpc.php"}
 and not starts_with(http.request.uri.path, "/wp-json")
 and not http.request.uri.path contains "preview"
 and not http.request.uri.query contains "s="
 and not http.cookie contains "wordpress_logged_in"
 and not http.cookie contains "comment_author"
 and not http.cookie contains "wp-postpass")
```

For WooCommerce also exclude `/cart`, `/checkout`, `/my-account`, `wc-ajax` and the
`woocommerce_items_in_cart`, `woocommerce_cart_hash` and `wp_woocommerce_session` cookies.

Settings: eligible for cache, edge TTL overriding origin (for example 1800s), status code
TTL no-store for 300-599, and purge the cache on publish from the CMS or a deploy hook.
Test logged in, logged out and with a cart before relying on it.
