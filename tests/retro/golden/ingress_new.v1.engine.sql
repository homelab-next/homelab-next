CREATE TABLE IF NOT EXISTS "lake"."retro"."ingress_new" (
    "day" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "dst_ip" VARCHAR NOT NULL,
    "port" BIGINT NOT NULL,
    "protocol" VARCHAR NOT NULL,
    "first_seen" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "connections" BIGINT NOT NULL,
    "sources" BIGINT NOT NULL,
    "found_at" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "tlp" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(day)']
);
