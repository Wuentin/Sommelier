# Sommelier

A terminal tool that lists the hostnames of an organization from public Certificate Transparency (CT) logs, using crt.sh.

It searches by organization, domain or brand, helps sort the root domains found, repeats the search on each accepted root, and exports the result as text and CSV files.

It only queries crt.sh. It never contacts the hosts it finds. Use it on organizations you are authorized to assess.

## Installation

Requirements: Python 3.11 or later, [pipx](https://pipx.pypa.io/), `psql` for the database source and `curl` for the website source.

On macOS:

```bash
brew install pipx libpq
pipx ensurepath
echo 'export PATH="$(brew --prefix libpq)/bin:$PATH"' >> ~/.zshrc
```

Open a new terminal, then install from the folder containing `pyproject.toml`:

```bash
pipx install .
```

The `sommelier` command is then available everywhere (`sommelier.py` works too). Install from this folder only: a package with the same name on PyPI would be a different project.

| Command | Effect |
| --- | --- |
| `pipx install --force .` | update after a change in this folder |
| `pipx install --editable .` | follow changes in this folder without reinstalling |
| `pipx uninstall sommelier` | remove the tool, exported files are kept |

## Usage

```bash
sommelier --dir ~/recon/example
```

| Option | Effect |
| --- | --- |
| `--dir FOLDER` | folder to read from and export to (default: current folder) |
| `--still` | do not animate the vine |

Use one folder per organization. The full layout needs a terminal of 120 x 30 or more. Smaller sizes work with a reduced layout.

### Typical session

1. Type the organization name, keep `ORG` and `PSQL`, press Enter.
2. Press `v` to list root domains.
3. Accept the ones you own with `a`, reject the others with `x`.
4. Press `P` to search every accepted root.
5. Sort the new roots and press `P` again, until nothing new appears.
6. Press `e` to export.

### Keys

Letter keys work when the results table has the focus.

| Key | Action |
| --- | --- |
| Enter | run the search (from the Name field) |
| Ctrl+T / Ctrl+S | change the search type / the source |
| Escape | cancel the running search, keep the results |
| `a` / `x` / `u` | accept / reject / reset the selected root domain |
| `p` | search the selected root domain |
| `P` | search every accepted root not yet searched with the current source |
| `v` | switch between hosts and root domains |
| `c` | copy the selected name |
| Ctrl+O | list the organization names seen, to search or copy them |
| `e` | export |
| Ctrl+L twice | clear the results (exported files are kept) |
| `/` | go to the Name field |
| Ctrl+Q | quit |

### Reading the screen

| Label | Meaning |
| --- | --- |
| `AOC` / `SPIT` / `??` | accepted / rejected / to review |
| DOMAINES | root domains |
| TO TASTE | root domains left to review |
| Expires | expiry of the most recent certificate naming this host. Red: expired, and not covered by a wildcard |
| Wildcard | the host is covered by a valid wildcard certificate until this date |
| `INCOMPLETE` | a source failed: results may be missing, run the search again |

The filters (`Contains`, `Exclude`, `Show expired`, `Hide rejected`) only change the display. They never change the export.

## Exported files

| File | Content |
| --- | --- |
| `roots.txt` | accepted root domains |
| `rejected_roots.txt` | rejected root domains |
| `root_candidates.txt` | root domains left to review |
| `raw/sommelier_names.txt` | hostnames, one per line, without rejected roots |
| `sommelier_results.csv` | hostname, root, verdict, latest expiry, wildcard expiry, sources |

Exports are merged with the existing files. Lines added by hand and comments are kept. A root leaves a file only when its verdict changes. `roots.txt` and `rejected_roots.txt` are loaded at startup.



## Enumeration

### Method

Public certificate authorities record the certificates they issue in public logs, which crt.sh indexes. Each certificate lists the hostnames it covers, so these logs reveal hosts without sending any traffic to them.

The search is a loop:

```
organization name -> certificates -> root domains -> review
                          ^                            |
                          +---- search each root <-----+
```

A certificate often covers several root domains. Searching one root can therefore reveal another, which is reviewed and searched in turn. The loop ends when no new root appears.

### Search types

| Type | Finds | Limits |
| --- | --- | --- |
| ORG | certificates carrying the organization name | only OV and EV certificates contain it. DV certificates (Let's Encrypt and most others) do not |
| DOMAIN | every name in the certificates that mention the domain | main search |
| BRAND | any name containing the text, across all domains | website only, slow, many unrelated results |

For ORG, start with the shortest form of the name, then try the variants listed by Ctrl+O. Check for unrelated companies with the same name, and skip names of providers such as `Cloudflare, Inc.`

### Database queries (PSQL)

ORG and DOMAIN use the same query. It returns every name of each matching certificate, with its latest expiry date:

```bash
psql -X -q -t -A -w -F $'\t' -v ON_ERROR_STOP=1 -v term="example.com" \
  -h crt.sh -p 5432 -U guest certwatch <<'SQL'
SELECT ci.NAME_TYPE, ci.NAME_VALUE, max(x509_notAfter(ci.CERTIFICATE))
FROM certificate_and_identities ci
WHERE plainto_tsquery('certwatch', :'term') @@ identities(ci.CERTIFICATE)
GROUP BY ci.NAME_TYPE, ci.NAME_VALUE;
SQL
```

To list only hostnames by hand:

```bash
D=example.com
psql -X -t -A -h crt.sh -p 5432 -U guest certwatch -c \
  "SELECT DISTINCT ci.NAME_VALUE FROM certificate_and_identities ci
   WHERE plainto_tsquery('certwatch', '$D') @@ identities(ci.CERTIFICATE)" \
  | sed 's/^\*\.//' | tr 'A-Z' 'a-z' \
  | grep -E '^([a-z0-9_-]+\.)+[a-z][a-z0-9-]+$' | sort -u
```

To list only organization names, add this condition to the query:

```sql
AND ci.NAME_TYPE = '2.5.4.10'
```

### Website queries (WEB)

| Type | Value of `q` |
| --- | --- |
| ORG | `Example Corp` |
| DOMAIN | `example.com`, then `%.example.com` |
| BRAND | `%example%` |

```bash
curl -sS -G "https://crt.sh/" --data-urlencode "q=%.example.com" --data "output=json" \
  | jq -r '.[] | .common_name, .name_value' | sort -u
```

- `%` is the wildcard. In a URL typed by hand, write it `%25`.
- Both fields matter: `name_value` holds the names matching the search, `common_name` can belong to another root domain.
- The website often answers with an error or an invalid page. The tool retries, 5 times by default.
- `Web: skip expired` adds `exclude=expired`. It is lighter, but hides every host whose certificates have all expired. Such a search is marked as partial and does not count as a full search.

`BOTH` runs the database and website searches together and merges the results.

### Processing

1. Lowercase the names, and remove schemes, ports and trailing dots.
2. Drop values that are not hostnames, such as countries, emails and IP addresses. Unusual names that are dropped are reported in the log.
3. Group hosts by root domain with the Public Suffix List. On shared platforms each customer is a separate root, for example `example.azurewebsites.net`.
4. Merge duplicates, keeping the latest expiry date and every source.

### Expired certificates and wildcards

An expired certificate does not mean the host is gone, and a valid one does not mean it is online.

A common case is a move to a wildcard certificate. `*.example.com` covers `shop.example.com`, so the individual certificate of `shop` is no longer renewed and appears expired. The Wildcard column shows these hosts. A wildcard covers one level only: not `a.b.example.com`, and not `example.com` itself.

Hosts created behind a wildcard may never appear in CT logs. For these domains, DNS bruteforce and permutations are needed.

