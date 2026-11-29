- lake-writer: the empty `lake_writer_max_oldest_age_overrides` default no longer reaches `ensure-tables` as the text
  `None` (a `{% for %}` template that renders nothing is `None` under Ansible 2.19+), which failed every deploy of the role
  after #722. The value is now a filter chain that always yields a string; a static test refuses bare loop-template vars.
