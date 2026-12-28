# Changelog

## v2.0.0 — Security Analytics Dashboard

- Operational opens locally. The public Demonstration uses synthetic data only and includes a narrated, seven-event identity walkthrough.
- Review priority, risk and suggested next steps in the alert queue. Filter by rule, entity or priority.
- Analyze selected AWS CloudTrail, Google Cloud Audit and Azure Activity exports through the existing log pipeline.
- Enable session notifications for new findings and inspect a median-based volume comparison in Overview.
- Give portal viewers aggregate counts only. Analysts retain access to per-agent summaries, and owners administer credentials.
- Run 87 labeled cases across 40 checks and reproduce three SQLite benchmarks. See [validation notes](docs/validation.md).

Existing inputs and saved scans remain supported. No database migration is required. Set the optional viewer role through the trusted identity provider. The dashboard remains a private, single-operator application. Review [deployment instructions](OPERATIONS.md) before connecting private data.
