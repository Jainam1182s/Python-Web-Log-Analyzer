# Historical traffic sources and reuse terms

This independent student portfolio uses public research archives. No affiliation, endorsement, privileged access or employment with the organizations is implied. The samples illustrate workload changes. They do not establish security incidents or provide a live feed.

## What changed

The project author selected excerpts, converted times to UTC, grouped HTTP responses into one-minute bins by status class and omitted all other fields. Each entry in [traffic.json](traffic.json) consists of a UTC start minute since the Unix epoch and rows of five counts, in order from 1xx to 5xx. A zero means no matching record in the excerpt. Endpoints may be partial. Summary statistics apply only to these samples.

No source IPs, aliases, user IDs, paths, request bodies, tokens, referrers or user agents are published in the historical replay. The separate sign-in investigation uses invented records. Keep the source credits, notices, links and modification notes with copies. The original terms for each contribution remain applicable.

## Polish online shop

[Online Shop Server Logs for Bot Traffic and Web Usage Analysis (Dec 2025) Anonymized](https://doi.org/10.5281/zenodo.18895701), Grzegorz Chodak, Wrocław University of Science and Technology. Copyright © 2026 Grzegorz Chodak. Adapted under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The shop is unnamed. The replay covers the first 225 UTC minutes (15,134 requests) in the initial 20,000 matching Combined Log Format records. Local midnight on December 7 corresponds to 23:00 UTC on December 6.

## OpenCitations

[OpenCitations HTTP access logs, January–April 2026](https://doi.org/10.5281/zenodo.20289873), Mario Petrella and Arcangelo Massari, University of Bologna. [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). The replay groups the first 100,000 January CSV rows by the date and HTTP response code fields. The data publisher's raw files have additional fields that are unsuitable for a public demo.

## Charles University

[Charles University SIS Access Log Dataset](https://doi.org/10.5281/zenodo.3241445), Martin Maňásek and Petr Tůma, Charles University. Adapted under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). An educational workload demonstration based on the first 30,000 matching anonymized HTTP records in the first data block of the SIS archive. Block order can differ from chronological order and this sample cannot establish total site traffic.

## NASA Kennedy Space Center

[NASA-HTTP, Internet Traffic Archive](https://ita.ee.lbl.gov/html/contrib/NASA-HTTP.html). Collected by Jim Dumoulin at NASA Kennedy Space Center and contributed by Martin Arlitt and Carey Williamson at the University of Saskatchewan. The archive allows redistribution and asks users to restrict analysis to general traffic patterns. We counted 4,963 supported requests from the first 5,000 lines of the August 1995 trace. Thirty-seven lines did not match the local parser. This replay shows site-wide traffic only.

## Maintenance

Keep attribution and links visible in forks and deployments. Review the source terms before replacing a sample, and check the generated pages for personal information. No contributor's name or logo should be used to suggest sponsorship. The CC BY materials are provided without warranty under [the license terms](https://creativecommons.org/licenses/by/4.0/legalcode). Neither CC license overrides applicable privacy or trademark rights.
