# DNS cleanup after a hosting move

1. Export the zone first (Cloudflare: DNS > Records > Export) and keep the file.
2. Delete records that point at the retired server, and control-panel hostnames
   (cpanel, whm, webmail, webdisk, autodiscover, autoconfig, cpcalendars, cpcontacts, ftp)
   and their SRV/TXT discovery records, if the old panel and its mail are gone.
3. Keep: apex and www, MX, SPF, DKIM selectors in use, DMARC, and verification TXT records
   (Google, Microsoft, Meta) unless you know they are unused.
4. Mail hostnames (mail, smtp, imap) must be DNS-only, never proxied.
5. After deleting, check with `dig +short <name> @1.1.1.1` and send a test email.
