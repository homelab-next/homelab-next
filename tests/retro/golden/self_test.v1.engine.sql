CREATE TABLE IF NOT EXISTS "lake"."retro"."self_test" (
    "uid" VARCHAR NOT NULL,
    "time" TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    "query_hostname" VARCHAR NOT NULL,
    "src_endpoint" ROW("ip" VARCHAR) NOT NULL,
    "run_id" VARCHAR NOT NULL,
    "tlp" VARCHAR NOT NULL
)
WITH (
    format = 'PARQUET',
    partitioning = ARRAY['day(time)']
);
