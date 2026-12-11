---
name: rdns
description: Manage DNS records on a rust-dns server with the `rdns` CLI (or its REST API) — add a host, change a host's IP address, delete a host or one of its addresses, list records. Use when the user asks to add, point, repoint, change, replace, remove or look up an A / AAAA (or other) record or hostname on their rust-dns servers (e.g. "point nas.home.example.com at 10.0.0.5", "remove 10.1.2.3 from www", "what does printer resolve to").
---

# rdns — DNS records on rust-dns

`rdns` is the rust-dns command-line client; every change goes through the
server's API with the caller's rights (a standby refuses writes).

## Signing in

`rdns` uses saved profiles (`~/.config/rdns/…`, or `$RDNS_CONFIG`):

- `rdns whoami` shows the server and user; run it first.
- Not signed in: ask the user to run `! rdns login https://dns.example.com -u USER`
  (it prompts for the password and MFA code; never ask for them in chat), or
  `rdns login URL --with-token`.
- One-off: `RDNS_SERVER=https://… RDNS_TOKEN=rdns_… rdns …`. Never print a token.
- Several servers: `rdns profile` lists them, `-p NAME` picks one.

Changes go to the **primary**; a standby answers `409 read_only_standby`.

## Records

Names are full (`www.example.com`); the zone is the longest of the user's
zones containing it (or `-z ZONE` with a relative name, `@` = apex).

| Goal | Command |
|---|---|
| Look up a name / a zone / search | `rdns dns ls www.example.com` · `rdns dns ls example.com` · `rdns dns ls 10.1.2` |
| Add a record (others at the name stay) | `rdns dns add www.example.com A 10.1.2.2 [--ttl 300]` |
| **Change a host's IP** (A records become exactly these) | `rdns dns set www.example.com A 10.1.2.3` |
| Several addresses | `rdns dns set www.example.com A 10.1.2.3 10.1.2.4` |
| Only the TTL | `rdns dns set www.example.com A --ttl 600` (`--ttl default` = zone's) |
| **Delete one host + type + address** | `rdns dns rm www.example.com A 10.1.2.3` |
| Delete every record of a type | `rdns dns rm www.example.com AAAA -y` |
| Delete the host entirely | `rdns dns rm www.example.com -y` |
| Many records at once (one transaction) | `rdns dns apply example.com FILE [--dry-run]` |
| Self-registration that expires | `rdns dns add laptop.example.com A 10.1.2.9 --expires 24h` |

- `set` is one transaction: records already holding a wanted value stay,
  the others are deleted, missing ones added; other types at the name are
  untouched. IPv4 and IPv6 are separate sets (`A`, `AAAA`): set each.
  Output: `Deleted` / `Added` / `Updated` (TTL) / `Kept`.
- `rm` matches values loosely (`2001:DB8:0::1` = `2001:db8::1`) and asks
  before deleting more than one record unless `-y`.
- `--json` prints the server's JSON (for scripting).

## Before and after a change

1. Unless the user spelled out the exact change, run `rdns dns ls <name>`
   first and say what will change.
2. `rm` of more than one record, `rm` of a whole name, and `set` (which
   deletes the other values) remove data: confirm unless the user asked for
   exactly that.
3. Afterwards `rdns dns ls <name>` (and optionally `dig @server name`) to
   show the result.

## Errors

- `403`: no editor role on the zone, or the token's scope excludes it.
- `409 read_only_standby`: this is a standby; use the primary's profile.
- `409` mentioning CNAME: a CNAME at the name excludes other types.
- `… is not in any zone you can see`: no visible zone contains the name (`rdns zone ls`).

## The REST API directly (no `rdns`)

Base `<server>/rust-dns/api`, header `Authorization: Bearer <token>`; names
relative to the zone (`www`, `@`) or fully qualified with a trailing dot.

```sh
# Replace www's A records with exactly these (one transaction)
curl -X PUT -H "Authorization: Bearer $T" -H 'content-type: application/json' \
  -d '{"values":["10.1.2.3"],"ttl":300}' "$S/rust-dns/api/zones/example.com/rrsets/www/A"
# Delete one host + type + address (exact; 404 when absent)
curl -X DELETE -H "Authorization: Bearer $T" \
  "$S/rust-dns/api/zones/example.com/records?name=www&type=A&value=10.1.2.3"
# Delete everything at www (add &type=A for one type)
curl -X DELETE -H "Authorization: Bearer $T" "$S/rust-dns/api/zones/example.com/records?name=www"
```

Every endpoint, with examples, is at `<server>/rust-dns/docs`.
