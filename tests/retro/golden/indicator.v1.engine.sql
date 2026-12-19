CREATE TABLE IF NOT EXISTS "lake"."retro"."indicator" (
    "indicator_id" VARCHAR NOT NULL,
    "kind" VARCHAR NOT NULL,
    "value" VARCHAR NOT NULL,
    "intel_type" VARCHAR NOT NULL,
    "attribute_id" BIGINT NOT NULL,
    "batch_id" VARCHAR NOT NULL,
    "status" VARCHAR NOT NULL,
    "reason" VARCHAR,
    "seen_at" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "run_id" VARCHAR NOT NULL,
    "tlp" VARCHAR NOT NULL,
    "source" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(seen_at)']
);
