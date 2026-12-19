CREATE TABLE IF NOT EXISTS "lake"."retro"."sighting" (
    "sighting_id" VARCHAR NOT NULL,
    "indicator_id" VARCHAR NOT NULL,
    "kind" VARCHAR NOT NULL,
    "value" VARCHAR NOT NULL,
    "event_table" VARCHAR NOT NULL,
    "event_column" VARCHAR NOT NULL,
    "entity_kind" VARCHAR NOT NULL,
    "entity" VARCHAR NOT NULL,
    "events" BIGINT NOT NULL,
    "entities" BIGINT NOT NULL,
    "noisy" BOOLEAN NOT NULL,
    "first_event" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "last_event" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "window_from" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "window_to" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "table_oldest" TIMESTAMP(6) WITH TIME ZONE,
    "intel_at" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "lag_s" BIGINT NOT NULL,
    "found_at" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "found_how" VARCHAR NOT NULL,
    "caught_at_the_time" BOOLEAN NOT NULL,
    "batch_id" VARCHAR NOT NULL,
    "run_id" VARCHAR NOT NULL,
    "tlp" VARCHAR NOT NULL,
    "source" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(found_at)']
);
