---
group: Added
---
role `compose_app`: a `sqlite` or `tree` entry of `compose_app_export_files` may name `compose_service`, the service whose data it copies. The export manifest then records that service's image digest beside each file, as it already did for database dumps (ADR-0042 decision 10). A name the application does not have is refused. The modules whose copies belong to one service set it; copies of state that no container writes (the status hub, the pipeline, the controller and the risk scorer) record no digest.
