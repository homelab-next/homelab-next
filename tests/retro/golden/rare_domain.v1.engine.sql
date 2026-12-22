CREATE TABLE IF NOT EXISTS "lake"."retro"."rare_domain" (
    "day" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "domain" VARCHAR NOT NULL,
    "hosts" BIGINT NOT NULL,
    "queries" BIGINT NOT NULL,
    "first_query" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "example_src" VARCHAR,
    "first_listed" VARCHAR,
    "band" VARCHAR,
    "is_dga" BOOLEAN,
    "found_at" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "tlp" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(day)']
);
