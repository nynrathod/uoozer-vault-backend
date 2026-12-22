-- Rebaseline migration bookkeeping onto the canonical history.
--
-- A backend build shipped a 10-file baseline numbered 1..10. Databases
-- started from that build already carry the complete schema — the baseline
-- is logically identical to the canonical 12-migration history — but the
-- recorded versions do not match the canonical numbering, so sqlx would
-- try to replay the canonical DDL over the existing schema on the next
-- start and fail.
--
-- This script rewrites those bookkeeping rows to the canonical versions
-- and checksums. Data and schema are not touched.
--
-- When to run: once, against a database whose server (or test suite) was
-- started from the 10-file baseline — typically a local development
-- database. It is a no-op for every other database, including fresh ones
-- and production databases migrated straight from the canonical files.
--
-- Usage, from the backend directory:
--   psql "<DATABASE_URL>" -f scripts/rebaseline_migrations.sql
--
-- Checksums are SHA-384 of each canonical migration file, the same digest
-- sqlx records in _sqlx_migrations when it applies a migration itself.

DO $$
DECLARE
    baseline_rows int;
BEGIN
    IF to_regclass('_sqlx_migrations') IS NULL THEN
        RAISE NOTICE 'no migration history yet — nothing to rebaseline';
        RETURN;
    END IF;

    SELECT count(*) INTO baseline_rows
    FROM _sqlx_migrations
    WHERE version BETWEEN 1 AND 10 AND success;

    IF baseline_rows = 0 THEN
        RAISE NOTICE 'canonical history already in place — nothing to do';
        RETURN;
    END IF;

    IF baseline_rows <> 10 THEN
        RAISE EXCEPTION
            'the 1..10 baseline is only partially applied (% of 10 rows); this cannot be rebaselined automatically — restore it from a backup or recreate the database',
            baseline_rows;
    END IF;

    -- Rows marked unsuccessful are aborted attempts: their transaction
    -- rolled back, but sqlx still refuses to start while they exist.
    DELETE FROM _sqlx_migrations WHERE NOT success;

    DELETE FROM _sqlx_migrations WHERE version BETWEEN 1 AND 10;

    INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time)
    VALUES
        (20250101000001, 'create users table', now(), true, decode('cd2699d2e4c273ca53d59cd5cc69a98902a648aee73e6e76fa7e2d92a76bd0996e2f1fca2a43706b2a71784c8e7916a8', 'hex'), 0),
        (20250101000002, 'create devices table', now(), true, decode('17b416e6343548d8bd1ae0e2f5b4a498c46a6af53f0f44bb2966a2c4f977088ee0ca95ef6640f0ebadcb48c2a2877295', 'hex'), 0),
        (20250101000003, 'create sessions table', now(), true, decode('c4d386ca9455326fd71f843df8be29a9a180bef121e00e4cbd45e25bb6db3d441e5c6dd5cfb9f45f50736b9e26cebf4b', 'hex'), 0),
        (20250101000004, 'create folders table', now(), true, decode('6426d12810bcf5505f4b1893738e828f991ec18771aed0909696f00f76b1858626bd24c82437480ba2d5c6cf3d788c2c', 'hex'), 0),
        (20250101000005, 'create files table', now(), true, decode('80f68e397b768634cbb6f8563a53a076e6afded92d7fefe996d0423587d5dc9cfb879bbe60112021352c3e16e7ba0f1d', 'hex'), 0),
        (20250101000006, 'create file versions table', now(), true, decode('e63adc6e8075d371894486ac456e98694990bbec72679166c0ee08d8c55b485651daa2e1b25b49ae69da2fb2709c711c', 'hex'), 0),
        (20250101000007, 'create file chunks table', now(), true, decode('6342fd688171b35ece1759bab8ee6bf99e096247697506f971f4ed0484b1ca0f9fe4483537a655850bd3085a41fcca38', 'hex'), 0),
        (20250101000008, 'create audit logs table', now(), true, decode('fb5e7d3c39b425f6fc214a77899489623772aea8e5ebda49dcdfa7d2dd44bf5fcb7b2684cdf6168d2a5beb18bfc0926a', 'hex'), 0),
        (20250102000000, 'add shares and file keys', now(), true, decode('04cd394f143b17e430eb43f6be241dca859c5f6e8ef05f0471dc870ee5107eabca964355246f5e0574f7e8464d13d9fc', 'hex'), 0),
        (20250103000000, 'trash cascade pending deletions', now(), true, decode('b3d6f2e7247bd255b965c0a31c5c35e519e6f316d4358615bbc2a549fc0287bb35e30c7ad1f5afd701cf1906e6788fd2', 'hex'), 0),
        (20250104000000, 'create pending signups table', now(), true, decode('011ec32522a22294b8577abde650380f1213e1579e5118cd1d82946c7bf227889a008204c2b5363fa7b8c824029c1a4b', 'hex'), 0),
        (20260101000000, 'create notes', now(), true, decode('5bb3b8b3e9ca943a6099a315d196aac45b566e5f152c4d45dac03b6c97fbffecc7d45fa72e042e263e07f3e7c8f8f531', 'hex'), 0)
    ON CONFLICT (version) DO NOTHING;

    RAISE NOTICE 'rebaselined the 1..10 baseline onto the canonical 12-migration history';
END $$;
