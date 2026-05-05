# SQL Sanity Check

Korean SQL review web app for Databricks SQL. It validates common dialect mistakes, suggests a safer query draft, and flags expensive scan patterns with a concise sarcastic review.

The default policy is review-only. The app does not execute user SQL. Results such as "review passed", "needs changes", and "do not run" are gate decisions for a later approved execution flow.

## Checks

- Databricks dialect issues such as unsupported `AT TIME ZONE` and SQL Server-style `SELECT TOP`.
- Risky write or DDL statements.
- Scan risks such as `SELECT *`, missing filters, missing partition/filter columns, `CROSS JOIN`, leading wildcard `LIKE`, and unbounded `ORDER BY`.
- Rewrite hints that prepare the query for Databricks `EXPLAIN FORMATTED` and later Genie integration.

## Run

Open `index.html` in a browser.

No build step or API key is required.
