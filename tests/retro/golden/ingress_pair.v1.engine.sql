CREATE TABLE IF NOT EXISTS "lake"."retro"."ingress_pair" (
    "dst_ip" VARCHAR NOT NULL,
    "port" BIGINT NOT NULL,
    "protocol" VARCHAR NOT NULL,
    "first_seen" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "last_seen" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "days_seen" BIGINT NOT NULL,
    "connections" BIGINT NOT NULL,
    "max_sources_day" BIGINT NOT NULL,
    "as_of" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "tlp" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(as_of)']
);
