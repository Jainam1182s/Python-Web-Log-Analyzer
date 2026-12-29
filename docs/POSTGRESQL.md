# Learn PostgreSQL through an investigation

Start with the question “Did three failed sign-ins lead to a successful session?” This lesson uses only generated events. It works in a disposable PostgreSQL database without any company data.

## 1. Learn the vocabulary

A database is a collection of data. A schema is a named space inside it. A table holds rows. Each row represents one thing, such as a sign-in, and columns record its properties. A primary key identifies a row. An index helps PostgreSQL find particular rows. A transaction groups changes so they can be committed together or rolled back.

SQL is the language. PostgreSQL is the server that executes it. Python talks to the server using psycopg. SQLite runs inside Python and uses files instead. Keep SQLite for a laptop presentation. Choose PostgreSQL when several writers need a shared store. Benchmark before making speed claims.

## 2. Open a practice session

Use the fresh Docker setup in [Operations](OPERATIONS.md) on a computer with Docker Compose. Open a terminal in the project and run the following after the services are healthy.

```powershell
docker compose exec db psql -h 127.0.0.1 -U analyst -d soc
```

At the prompt enter the analyst password from your private environment file. Do not paste it into SQL or commit it. If you already have a practice PostgreSQL server, open psql or the pgAdmin Query Tool for your practice database and use the same SQL below. The first exercises do not need the app tables.

## 3. Make four practice events

Run everything below in one session. TEMP tables disappear when the session ends.

```sql
SELECT current_database(), current_user;
CREATE TEMP TABLE practice_events (
  id integer PRIMARY KEY,
  at_time timestamptz NOT NULL,
  account text NOT NULL,
  ip inet NOT NULL,
  action text NOT NULL
);
INSERT INTO practice_events VALUES
 (1, '2026-01-01 10:00:00+00','lab-01','192.0.2.7','failure'),
 (2, '2026-01-01 10:00:10+00','lab-01','192.0.2.7','failure'),
 (3, '2026-01-01 10:00:20+00','lab-01','192.0.2.7','failure'),
 (4, '2026-01-01 10:00:30+00','lab-01','192.0.2.7','success');
SELECT * FROM practice_events ORDER BY at_time, id;
```

The UTC offset makes the timestamps unambiguous. The inet type validates addresses. These practice types illustrate PostgreSQL features. The application uses normalized text for these fields to share detection code with SQLite.

## 4. Filter, group and investigate

```sql
SELECT account, COUNT(*) AS failures, COUNT(DISTINCT ip) AS addresses
FROM practice_events
WHERE action = 'failure' AND ip <<= '192.0.2.0/24'::cidr
GROUP BY account HAVING COUNT(*) >= 3;
```

Expect one row for lab-01 with three failures from one address. WHERE filters individual records. GROUP BY collects them by account. HAVING filters the groups. The network operator checks membership in a subnet.

```sql
SELECT s.account, s.at_time AS signed_in, COUNT(f.id) AS prior_failures
FROM practice_events s JOIN practice_events f ON f.account = s.account
 AND f.action = 'failure'
 AND f.at_time BETWEEN s.at_time - interval '5 minutes' AND s.at_time
 AND (f.at_time, f.id) < (s.at_time, s.id)
WHERE s.action = 'success'
GROUP BY s.id HAVING COUNT(f.id) >= 3;
```

This self-join compares each success to earlier failures. Expect one match. It illustrates a five-minute window. The Python rule also resets on success. A matching pattern warrants investigation. Check account ownership, device and MFA before deciding what happened.

## 5. Experiment safely

```sql
BEGIN;
UPDATE practice_events SET at_time = at_time + interval '1 hour' WHERE id = 4;
-- Repeat the self-join above. You should get zero rows.
ROLLBACK;
CREATE INDEX practice_lookup ON practice_events(account, at_time);
EXPLAIN SELECT * FROM practice_events WHERE account='lab-01';
```

The rollback restores the original successful login. A sequential scan can be cheaper than using an index for four rows.

## 6. Explore the real schema with synthetic inputs

Follow the [sample collector instructions](OPERATIONS.md#choose-one-runtime) in a disposable Compose deployment. Generate a batch exercise, then save one review in Demonstration. The following queries are read-only. Tables appear after first use. The commands assume the Compose analyst role.

Training reviews use analyst.training_reviews. To inspect an Operational decision, use analyst.reviews after saving an Operational review. The console journal remains a separate SQLite store and the optional summary portal uses its own PostgreSQL database.

```sql
SELECT payload::jsonb->>'source' AS source, COUNT(*)
FROM analyst.live_events GROUP BY 1;

SELECT id, payload::jsonb->>'status' AS decision
FROM analyst.training_reviews ORDER BY id DESC LIMIT 10;

SELECT table_schema, table_name FROM information_schema.tables
WHERE left(table_schema,5) = 'scan_' ORDER BY 1,2;
```

Each scan has its own schema. Copy one schema name from the last query and replace SCHEMA_NAME below. The JSON extraction operator returns a field as text. Website deliveries are separate batches in analyst.site_batches.

```sql
SELECT detail::jsonb->>'rule' AS rule, risk
FROM SCHEMA_NAME.findings ORDER BY risk DESC LIMIT 10;
```

Type `\q` to exit psql. Keep training and operational databases separate. No automatic migration occurs.

**Interview answer** — “I used SQLite for standalone analysis and PostgreSQL for a shared collector. The agent sends batches. Python normalizes and correlates events. The database keeps evidence and review history. SQL lets me independently check a finding.”

Further practice: [PostgreSQL tutorial](https://www.postgresql.org/docs/current/tutorial.html), [network data types](https://www.postgresql.org/docs/current/datatype-net-types.html), [JSON functions](https://www.postgresql.org/docs/current/functions-json.html).
