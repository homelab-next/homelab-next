---
group: Fixed
---
cases mcp: `iris_list_cases` lists through `/manage/cases/filter` (every page, newest first), which answers by the key's case access. `/manage/cases/list` asks for `standard_user`, the bit that may also create and close cases, so the read-only reader the dfir-iris module sets up was refused there (403) and the tool always failed.
